# frozen_string_literal: true

require_relative "../scripts/risk_scorer"

class FakeEvent
  attr_reader :data, :tags

  def initialize(data = {})
    @data = data
    @tags = []
  end

  def get(path)
    path.scan(/\[([^\]]+)\]/).flatten.reduce(@data) do |value, key|
      value.is_a?(Hash) ? value[key] : nil
    end
  end

  def set(path, value)
    keys = path.scan(/\[([^\]]+)\]/).flatten
    parent = keys[0...-1].reduce(@data) do |current, key|
      current[key] ||= {}
    end
    parent[keys.last] = value
  end

  def tag(value)
    @tags << value
  end
end

class RiskScorerTest
  def assert_equal(expected, actual, description)
    return if expected == actual

    raise "#{description}: expected #{expected.inspect}, got #{actual.inspect}"
  end

  def test_scores_windows_process_chain_and_caps_score
    scorer = build_scorer
    event = FakeEvent.new(
      "process" => {
        "name" => 'C:\\Windows\\System32\\PowerShell.EXE',
        "parent" => { "name" => "C:\\Program Files\\Microsoft Office\\WINWORD.EXE" }
      },
      "event" => { "category" => ["Authentication"], "outcome" => "Failure" },
      "message" => "union select"
    )

    assert_equal [event], scorer.send(:filter, event), "filter return value"
    assert_equal 75, event.get("[event][risk_score]"), "combined risk score"
    assert_equal "high", event.get("[soc][risk][status]"), "high risk status"
    assert_equal(
      %w[authentication_failure shell_risky_context suspicious_payload_pattern],
      event.get("[soc][risk][reasons]"),
      "risk reasons"
    )
    assert_equal ["risk_assessed"], event.tags, "risk tag"
  end

  def test_records_threat_indicators_in_ecs_fields
    scorer = build_scorer
    event = FakeEvent.new(
      "source" => { "ip" => "203.0.113.8" },
      "destination" => { "ip" => "198.51.100.4" },
      "@metadata" => {
        "threat_intel" => {
          "source_ip" => "provider-a",
          "destination_ip" => "provider-a"
        }
      }
    )

    scorer.send(:filter, event)

    assert_equal 80, event.get("[event][risk_score]"), "threat intel risk score"
    assert_equal(
      ["203.0.113.8", "198.51.100.4"],
      event.get("[threat][indicator][ip]"),
      "threat indicator IPs"
    )
    assert_equal ["provider-a"], event.get("[threat][indicator][provider]"), "threat providers"
    assert_equal "ipv4-addr", event.get("[threat][indicator][type]"), "threat indicator type"
    assert_equal "high", event.get("[soc][risk][status]"), "high risk status"
  end

  def test_detects_url_encoded_payload_patterns
    scorer = build_scorer

    [
      "query=union%20select",
      "query=union+select",
      "path=..%2f..%2f..%2fetc/passwd"
    ].each do |url_path|
      event = FakeEvent.new("url" => { "path" => url_path })
      scorer.send(:filter, event)

      assert_equal 30, event.get("[event][risk_score]"), "encoded payload risk score for #{url_path}"
      assert_equal(
        ["suspicious_payload_pattern"],
        event.get("[soc][risk][reasons]"),
        "encoded payload reason for #{url_path}"
      )
    end
  end

  def test_uses_threshold_from_script_params
    scorer = build_scorer("25")
    event = FakeEvent.new(
      "event" => { "category" => ["authentication"], "outcome" => "failure", "failure_count" => 2 }
    )

    scorer.send(:filter, event)

    assert_equal 25, event.get("[event][risk_score]"), "multiple failure risk score"
    assert_equal "high", event.get("[soc][risk][status]"), "status at configured threshold"
  end

  def test_single_failed_login_adds_five
    scorer = build_scorer
    event = FakeEvent.new(
      "event" => { "category" => ["authentication"], "outcome" => "failure" }
    )

    scorer.send(:filter, event)

    assert_equal 5, event.get("[event][risk_score]"), "single failure risk score"
    assert_equal ["authentication_failure"], event.get("[soc][risk][reasons]"), "single failure reason"
  end

  def test_multiple_failed_logins_add_twenty_five
    scorer = build_scorer
    event = FakeEvent.new(
      "event" => { "category" => ["authentication"], "outcome" => "failure" },
      "authentication" => { "failure_count" => 4 }
    )

    scorer.send(:filter, event)

    assert_equal 25, event.get("[event][risk_score]"), "multiple failure risk score"
    assert_equal ["multiple_authentication_failures"], event.get("[soc][risk][reasons]"), "multiple failure reason"
  end

  def test_normal_shell_execution_adds_five
    scorer = build_scorer
    event = FakeEvent.new(
      "process" => { "name" => "C:\\Windows\\System32\\cmd.exe" }
    )

    scorer.send(:filter, event)

    assert_equal 5, event.get("[event][risk_score]"), "normal shell risk score"
    assert_equal ["shell_execution"], event.get("[soc][risk][reasons]"), "normal shell reason"
  end

  def test_shell_in_risky_context_adds_forty
    scorer = build_scorer
    event = FakeEvent.new(
      "process" => {
        "name" => "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
        "parent" => { "name" => "WINWORD.EXE" }
      }
    )

    scorer.send(:filter, event)

    assert_equal 40, event.get("[event][risk_score]"), "risky shell risk score"
    assert_equal ["shell_risky_context"], event.get("[soc][risk][reasons]"), "risky shell reason"
  end

  def test_base64_command_adds_fifty_five
    scorer = build_scorer
    event = FakeEvent.new(
      "process" => {
        "name" => "powershell.exe",
        "command_line" => "powershell.exe -EncodedCommand SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQAKQA="
      }
    )

    scorer.send(:filter, event)

    assert_equal 55, event.get("[event][risk_score]"), "base64 command risk score"
    assert_equal ["base64_command"], event.get("[soc][risk][reasons]"), "base64 command reason"
  end

  def test_marks_unmatched_events_as_low
    scorer = build_scorer
    event = FakeEvent.new

    scorer.send(:filter, event)

    assert_equal 0, event.get("[event][risk_score]"), "unmatched risk score"
    assert_equal "low", event.get("[soc][risk][status]"), "low risk status"
    assert_equal [], event.get("[soc][risk][reasons]"), "unmatched risk reasons"
  end

  def test_rejects_out_of_range_threshold
    begin
      Object.new.send(:register, { "threshold" => "101" })
    rescue ArgumentError
      return
    end

    raise "out-of-range risk score threshold was accepted"
  end


  def test_brute_force_starts_at_threshold_within_window
    scorer = build_scorer("70")
    events = (0...6).map { |i| failed_login("203.0.113.45", "2026-12-01T10:00:%02dZ" % i) }
    events.each { |event| scorer.send(:filter, event) }

    assert_equal 5, events[3].get("[event][risk_score]"), "4th failure is still a single failure"
    assert_equal 4, events[3].get("[soc][risk][failed_logins_in_window]"), "4th failure window count"
    assert_equal 70, events[4].get("[event][risk_score]"), "5th failure gets brute force weight"
    assert_equal "high", events[4].get("[soc][risk][status]"), "5th failure is high risk"
    assert_equal %w[authentication_failure brute_force], events[4].get("[soc][risk][reasons]"), "brute force reasons"
    assert_equal ["T1110"], events[4].get("[threat][technique][id]"), "MITRE technique"
    assert_equal 70, events[5].get("[event][risk_score]"), "every further failure stays high"
  end

  def test_failures_outside_window_are_forgotten
    scorer = build_scorer("70")
    4.times { |i| scorer.send(:filter, failed_login("203.0.113.45", "2026-12-01T10:00:%02dZ" % i)) }
    late = failed_login("203.0.113.45", "2026-12-01T10:10:00Z")

    scorer.send(:filter, late)

    assert_equal 1, late.get("[soc][risk][failed_logins_in_window]"), "old failures dropped from window"
    assert_equal 5, late.get("[event][risk_score]"), "no brute force after window expired"
  end

  def test_brute_force_is_counted_per_ip
    scorer = build_scorer("70")
    4.times { |i| scorer.send(:filter, failed_login("203.0.113.45", "2026-12-01T10:00:%02dZ" % i)) }
    other = failed_login("198.51.100.20", "2026-12-01T10:00:05Z")

    scorer.send(:filter, other)

    assert_equal 1, other.get("[soc][risk][failed_logins_in_window]"), "other IP has its own counter"
    assert_equal 5, other.get("[event][risk_score]"), "other IP is not brute forcing"
  end

  def test_successful_login_after_brute_force_is_high
    scorer = build_scorer("70")
    5.times { |i| scorer.send(:filter, failed_login("203.0.113.45", "2026-12-01T10:00:%02dZ" % i)) }
    success = successful_login("203.0.113.45", "2026-12-01T10:00:06Z")

    scorer.send(:filter, success)

    assert_equal 85, success.get("[event][risk_score]"), "success after brute force score"
    assert_equal ["success_after_brute_force"], success.get("[soc][risk][reasons]"), "success after brute force reason"
    assert_equal "high", success.get("[soc][risk][status]"), "success after brute force is high"
  end

  def test_normal_successful_login_is_low
    scorer = build_scorer("70")
    success = successful_login("203.0.113.45", "2026-12-01T10:00:06Z")

    scorer.send(:filter, success)

    assert_equal 0, success.get("[event][risk_score]"), "plain successful login score"
    assert_equal "low", success.get("[soc][risk][status]"), "plain successful login status"
  end

  def test_rejects_invalid_brute_force_params
    [{ "brute_force_threshold" => "1" }, { "brute_force_window_seconds" => "0" }].each do |params|
      begin
        Object.new.send(:register, { "threshold" => "70" }.merge(params))
      rescue ArgumentError
        next
      end
      raise "invalid brute force params were accepted: #{params.inspect}"
    end
  end

  def run
    tests = %i[
      test_scores_windows_process_chain_and_caps_score
      test_records_threat_indicators_in_ecs_fields
      test_detects_url_encoded_payload_patterns
      test_uses_threshold_from_script_params
      test_single_failed_login_adds_five
      test_multiple_failed_logins_add_twenty_five
      test_normal_shell_execution_adds_five
      test_shell_in_risky_context_adds_forty
      test_base64_command_adds_fifty_five
      test_marks_unmatched_events_as_low
      test_rejects_out_of_range_threshold
      test_brute_force_starts_at_threshold_within_window
      test_failures_outside_window_are_forgotten
      test_brute_force_is_counted_per_ip
      test_successful_login_after_brute_force_is_high
      test_normal_successful_login_is_low
      test_rejects_invalid_brute_force_params
    ]
    tests.each { |test| public_send(test) }
    puts "#{tests.length} risk scorer tests passed"
  end

  private

  def build_scorer(threshold = "50")
    scorer = Object.new
    scorer.send(:register, { "threshold" => threshold })
    scorer
  end

  def failed_login(ip, timestamp)
    FakeEvent.new(
      "@timestamp" => timestamp,
      "event" => { "category" => ["authentication"], "outcome" => "failure" },
      "source" => { "ip" => ip }
    )
  end

  def successful_login(ip, timestamp)
    FakeEvent.new(
      "@timestamp" => timestamp,
      "event" => { "category" => ["authentication"], "outcome" => "success" },
      "source" => { "ip" => ip }
    )
  end
end

RiskScorerTest.new.run
