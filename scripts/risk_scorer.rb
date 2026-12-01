# frozen_string_literal: true

require "time"

def register(params)
  @risk_score_threshold = Integer(params.fetch("threshold", "50"))
  unless (1..100).cover?(@risk_score_threshold)
    raise ArgumentError, "RISK_SCORE_THRESHOLD must be between 1 and 100"
  end

  # Brute force detection across events: every failed login from an IP that already
  # has >= brute_force_threshold failures inside the sliding window gets extra weight.
  @brute_force_threshold = Integer(params.fetch("brute_force_threshold", "5"))
  @brute_force_window_seconds = Integer(params.fetch("brute_force_window_seconds", "300"))
  unless @brute_force_threshold >= 2
    raise ArgumentError, "BRUTE_FORCE_THRESHOLD must be at least 2"
  end
  unless @brute_force_window_seconds.positive?
    raise ArgumentError, "BRUTE_FORCE_WINDOW_SECONDS must be positive"
  end
  # In-memory state shared by all Logstash pipeline workers, hence the mutex.
  # It is lost on Logstash restart; counts are rebuilt from new events.
  @failed_logins_by_ip = {}
  @brute_force_lock = Mutex.new
  @events_since_cleanup = 0
  @max_tracked_failures_per_ip = 1000

  @weights = {
    threat_intel_match: 80,
    authentication_failure: 5,
    multiple_authentication_failures: 25,
    brute_force: 65,
    success_after_brute_force: 85,
    shell_execution: 5,
    shell_risky_context: 40,
    base64_command: 55,
    suspicious_payload_pattern: 30
  }.freeze
  @shell_processes = %w[powershell pwsh cmd wscript cscript mshta bash sh zsh dash].freeze
  @document_processes = %w[winword excel outlook powerpnt acrord32].freeze
  @threat_intel_fields = {
    "[source][ip]" => "[@metadata][threat_intel][source_ip]",
    "[destination][ip]" => "[@metadata][threat_intel][destination_ip]",
    "[client][ip]" => "[@metadata][threat_intel][client_ip]"
  }.freeze
  @suspicious_payload_pattern =
    /(?:union(?:\s|%20|\+)+select|<\s*script|(?:\.\.(?:\/|%2f)){3,}|-enc(?:\s|%20|\+)+[a-z0-9+\/=%]{20,})/i
  @base64_command_pattern =
    /(?:base64(?:\.exe)?(?:\s+(?:-d|--decode)|\s)|-enc(?:odedcommand)?(?:\s|%20|\+)+[a-z0-9+\/=%]{20,}|frombase64string|[a-z0-9+\/]{40,}={0,2})/i
  @multiple_failure_pattern =
    /(?:multiple|repeated|brute.?force|consecutive)\s+(?:failed|unsuccessful)\s+(?:login|logon|authentication)|(?:failed|unsuccessful)\s+(?:login|logon|authentication)\s+(?:attempts?|count)\s*(?:>=?|:|=)?\s*[2-9]|\d+\s+(?:failed|unsuccessful)\s+(?:login|logon|authentication)\s+(?:attempts?|count)?/i
  @normalize_proc = lambda do |value|
    value.to_s.tr("\\", "/").split("/").last.to_s.downcase.sub(/\.exe\z/, "")
  end
end

def filter(event)
  categories = Array(event.get("[event][category]")).map { |value| value.to_s.downcase }
  outcome = event.get("[event][outcome]").to_s.downcase
  event_code = event.get("[event][code]").to_s
  score = 0
  reasons = []

  threat_ips = []
  threat_providers = []
  @threat_intel_fields.each do |field, metadata_field|
    provider = event.get(metadata_field)
    next unless provider && provider != "not_found"

    threat_ips << event.get(field)
    threat_providers << provider
  end

  unless threat_providers.empty?
    score += @weights[:threat_intel_match]
    reasons << "threat_intel_match"
    event.set("[threat][indicator][ip]", threat_ips.compact.uniq)
    event.set("[threat][indicator][provider]", threat_providers.uniq)
    event.set("[threat][indicator][type]", "ipv4-addr")
  end

  auth_failure = (categories.include?("authentication") && outcome == "failure") || event_code == "4625"
  auth_success = (categories.include?("authentication") && outcome == "success") || event_code == "4624"

  if auth_failure
    failure_count_fields = [
      "[authentication][failure_count]",
      "[authentication][failed_attempt_count]",
      "[authentication][failed_login_attempts]",
      "[event][failure_count]",
      "[event][failed_attempt_count]",
      "[event][failed_login_count]",
      "[failed_login_count]",
      "[failed_login_attempts]",
      "[failure][count]",
      "[login][failure_count]",
      "[winlog][event_data][FailureCount]",
      "[winlog][event_data][LogonFailureCount]"
    ]
    failure_count = failure_count_fields.filter_map do |field|
      value = event.get(field)
      Integer(value, exception: false) if value
    end.max
    raw_text = [
      event.get("[message]"),
      event.get("[event][reason]")
    ].compact.join(" ")
    multiple_failures =
      (failure_count && failure_count >= 2) ||
      raw_text.match?(@multiple_failure_pattern)

    if multiple_failures
      score += @weights[:multiple_authentication_failures]
      reasons << "multiple_authentication_failures"
    else
      score += @weights[:authentication_failure]
      reasons << "authentication_failure"
    end
  end

  attacker_ip = event.get("[source][ip]") || event.get("[client][ip]")
  if attacker_ip && (auth_failure || auth_success)
    recent_failures = count_recent_failures(attacker_ip.to_s, event_epoch(event), auth_failure)
    event.set("[soc][risk][failed_logins_in_window]", recent_failures)

    if recent_failures >= @brute_force_threshold
      if auth_failure
        score += @weights[:brute_force]
        reasons << "brute_force"
      else
        score += @weights[:success_after_brute_force]
        reasons << "success_after_brute_force"
      end
      event.set("[threat][technique][id]", ["T1110"])
      event.set("[threat][technique][name]", ["Brute Force"])
    end
  end

  process_name = @normalize_proc.call(event.get("[process][name]"))
  parent_name = @normalize_proc.call(event.get("[process][parent][name]"))
  raw_text = [event.get("[message]"), event.get("[url][path]")].compact.join(" ")
  command_line = event.get("[process][command_line]").to_s
  process_text = "#{raw_text} #{command_line}"

  if process_text.match?(@base64_command_pattern)
    score += @weights[:base64_command]
    reasons << "base64_command"
  elsif @shell_processes.include?(process_name)
    risky_shell_context =
      @document_processes.include?(parent_name) ||
      /(?:invoke-webrequest|iwr|curl|wget|download(?:string|file)?|certutil|frombase64string|-enc(?:odedcommand)?|-w(?:indowstyle)?\s+hidden|[\/\\]temp[\/\\])/i.match?(process_text)
    if risky_shell_context
      score += @weights[:shell_risky_context]
      reasons << "shell_risky_context"
    else
      score += @weights[:shell_execution]
      reasons << "shell_execution"
    end
  end

  if raw_text.match?(@suspicious_payload_pattern)
    score += @weights[:suspicious_payload_pattern]
    reasons << "suspicious_payload_pattern"
  end

  score = [score, 100].min
  event.set("[event][risk_score]", score)
  event.set("[soc][risk][reasons]", reasons)
  status = score >= @risk_score_threshold ? "high" : (score > 0 ? "medium" : "low")
  event.set("[soc][risk][status]", status)
  event.tag("risk_assessed")
  [event]
end

# Records a failed login (when record is true) and returns how many failed logins
# this IP has inside the sliding window ending at the event's timestamp.
def count_recent_failures(ip, now, record)
  window_start = now - @brute_force_window_seconds
  @brute_force_lock.synchronize do
    failures = @failed_logins_by_ip[ip] ||= []
    failures.reject! { |time| time < window_start }
    failures << now if record
    failures.shift while failures.length > @max_tracked_failures_per_ip
    count = failures.length
    @failed_logins_by_ip.delete(ip) if failures.empty?

    @events_since_cleanup += 1
    if @events_since_cleanup >= 1000
      @failed_logins_by_ip.delete_if { |_, times| times.empty? || times.max < window_start }
      @events_since_cleanup = 0
    end
    count
  end
end

# Event time in epoch seconds, so replaying a Kafka backlog counts correctly.
def event_epoch(event)
  value = event.get("[@timestamp]")
  return Time.now.to_f if value.nil?
  return value.to_f if value.respond_to?(:to_f) && !value.is_a?(String)

  Time.parse(value.to_s).to_f
rescue ArgumentError
  Time.now.to_f
end
