import json
import boto3
import time
from datetime import datetime, timezone
from typing import Dict, List, Optional

# Initialize AWS clients
ec2_client = boto3.client('ec2')
ssm_client = boto3.client('ssm')
sns_client = boto3.client('sns')

# Configuration
SNS_TOPIC_ARN = 'arn:aws:sns:ap-south-1:343319775306:ec2-resource-alerts'
SSM_COMMAND_TIMEOUT = 60
IST_OFFSET = 5.5

def lambda_handler(event, context):
    """
    Main handler for CloudWatch Alarm events.
    Supports both SNS-wrapped and direct CloudWatch Alarms formats.
    """
    try:
        print(f"Received event: {json.dumps(event)}")
        
        # Parse CloudWatch Alarm message (handles both formats)
        alarm_data = parse_alarm_event(event)
        
        if not alarm_data:
            print("Invalid alarm event or not actionable")
            return {'statusCode': 200, 'body': 'Event ignored'}
        
        # Only process ALARM state
        if alarm_data['state'] != 'ALARM':
            print(f"Alarm state is {alarm_data['state']}, ignoring")
            return {'statusCode': 200, 'body': 'Not in ALARM state'}
        
        # Get instance details
        instance_info = get_instance_details(alarm_data['instance_id'])
        
        if not instance_info:
            send_error_alert(alarm_data, "Instance not found or inaccessible")
            return {'statusCode': 404, 'body': 'Instance not found'}
        
        # Execute diagnostic script via SSM
        diagnostic_output = execute_ssm_diagnostics(alarm_data['instance_id'])
        
        if not diagnostic_output:
            send_error_alert(alarm_data, "SSM diagnostic execution failed")
            return {'statusCode': 500, 'body': 'SSM execution failed'}
        
        # Analyze root cause
        root_cause_analysis = analyze_diagnostics(
            diagnostic_output, 
            alarm_data['metric_name']
        )
        
        # Send formatted alert
        send_diagnostic_alert(
            alarm_data,
            instance_info,
            diagnostic_output,
            root_cause_analysis
        )
        
        return {
            'statusCode': 200,
            'body': json.dumps('Alert sent successfully')
        }
        
    except Exception as e:
        print(f"Error in lambda_handler: {str(e)}")
        return {
            'statusCode': 500,
            'body': json.dumps(f'Error: {str(e)}')
        }


def parse_alarm_event(event: Dict) -> Optional[Dict]:
    """
    Parse CloudWatch Alarm event from BOTH formats:
    1. SNS-wrapped format (legacy)
    2. Direct CloudWatch Alarms format (new)
    """
    try:
        # Format 1: SNS-wrapped (legacy format)
        if 'Records' in event:
            message = json.loads(event['Records'][0]['Sns']['Message'])
            
            alarm_name = message.get('AlarmName', '')
            state = message.get('NewStateValue', '')
            reason = message.get('NewStateReason', '')
            timestamp = message.get('StateChangeTime', '')
            
            # Extract instance ID from dimensions
            instance_id = None
            for dimension in message.get('Trigger', {}).get('Dimensions', []):
                if dimension['name'] == 'InstanceId':
                    instance_id = dimension['value']
                    break
            
            if not instance_id:
                print("No InstanceId found in alarm dimensions")
                return None
            
            # Extract metric information
            trigger = message.get('Trigger', {})
            metric_name = trigger.get('MetricName', '')
            threshold = trigger.get('Threshold', 0)
            
            return {
                'alarm_name': alarm_name,
                'state': state,
                'reason': reason,
                'timestamp': timestamp,
                'instance_id': instance_id,
                'metric_name': metric_name,
                'threshold': threshold
            }
        
        # Format 2: Direct CloudWatch Alarms format (new format)
        elif 'source' in event and event['source'] == 'aws.cloudwatch':
            alarm_data = event.get('alarmData', {})
            state_data = alarm_data.get('state', {})
            config = alarm_data.get('configuration', {})
            
            alarm_name = alarm_data.get('alarmName', '')
            state = state_data.get('value', '')
            reason = state_data.get('reason', '')
            timestamp = state_data.get('timestamp', '')
            
            # Extract instance ID from metrics configuration
            instance_id = None
            metrics = config.get('metrics', [])
            if metrics:
                dimensions = metrics[0].get('metricStat', {}).get('metric', {}).get('dimensions', {})
                instance_id = dimensions.get('InstanceId')
            
            if not instance_id:
                print("No InstanceId found in alarm configuration")
                return None
            
            # Extract metric information
            metric_name = ''
            threshold = 0
            if metrics:
                metric_name = metrics[0].get('metricStat', {}).get('metric', {}).get('name', '')
            
            # Extract threshold from reason string (hacky but works)
            if 'threshold' in reason.lower():
                import re
                threshold_match = re.search(r'threshold \((\d+\.?\d*)\)', reason)
                if threshold_match:
                    threshold = float(threshold_match.group(1))
            
            return {
                'alarm_name': alarm_name,
                'state': state,
                'reason': reason,
                'timestamp': timestamp,
                'instance_id': instance_id,
                'metric_name': metric_name,
                'threshold': threshold
            }
        
        else:
            print(f"Unknown event format: {event.keys()}")
            return None
        
    except Exception as e:
        print(f"Error parsing alarm event: {str(e)}")
        return None


def get_instance_details(instance_id: str) -> Optional[Dict]:
    """
    Retrieve EC2 instance metadata.
    """
    try:
        response = ec2_client.describe_instances(InstanceIds=[instance_id])
        
        if not response['Reservations']:
            return None
        
        instance = response['Reservations'][0]['Instances'][0]
        
        # Extract tags
        tags = {tag['Key']: tag['Value'] for tag in instance.get('Tags', [])}
        
        return {
            'instance_id': instance_id,
            'instance_type': instance.get('InstanceType', 'unknown'),
            'state': instance.get('State', {}).get('Name', 'unknown'),
            'private_ip': instance.get('PrivateIpAddress', 'N/A'),
            'public_ip': instance.get('PublicIpAddress', 'N/A'),
            'availability_zone': instance.get('Placement', {}).get('AvailabilityZone', 'N/A'),
            'name': tags.get('Name', 'Unnamed'),
            'environment': tags.get('Environment', 'N/A'),
            'tags': tags
        }
        
    except Exception as e:
        print(f"Error getting instance details: {str(e)}")
        return None


def execute_ssm_diagnostics(instance_id: str) -> Optional[str]:
    """
    Execute diagnostic shell script on EC2 via SSM RunCommand.
    """
    
    diagnostic_script = """#!/bin/bash
echo "=== SYSTEM DIAGNOSTICS ==="
echo "Hostname: $(hostname)"
echo "Date/Time: $(date '+%Y-%m-%d %H:%M:%S %Z')"
echo "Uptime: $(uptime -p)"
echo ""

echo "=== LOAD AVERAGE ==="
uptime | awk -F'load average:' '{print $2}'
echo ""

echo "=== MEMORY USAGE ==="
free -m
echo ""

echo "=== SWAP USAGE ==="
swapon -s
echo ""

echo "=== TOP CPU PROCESSES ==="
echo "PID       USER     %CPU  %MEM  ETIME    COMMAND"
ps aux --sort=-%cpu | head -11 | tail -10 | awk '{printf "%-9s %-8s %-5s %-5s %-8s %s\\n", $2, $1, $3, $4, $10, $11}'
echo ""

echo "=== TOP MEMORY PROCESSES ==="
echo "PID       USER     %CPU  %MEM  ETIME    COMMAND"
ps aux --sort=-%mem | head -11 | tail -10 | awk '{printf "%-9s %-8s %-5s %-5s %-8s %s\\n", $2, $1, $3, $4, $10, $11}'
echo ""

echo "=== ZOMBIE PROCESSES ==="
ps aux | awk '{if($8=="Z") print $0}'
ZOMBIE_COUNT=$(ps aux | awk '{if($8=="Z") print $0}' | wc -l)
if [ $ZOMBIE_COUNT -eq 0 ]; then
    echo "No zombie processes detected"
fi
echo ""

echo "=== ENVIRONMENT DETECTION ==="
if command -v docker &> /dev/null; then
    echo "Docker: INSTALLED"
    docker ps --format "table {{.Names}}\\t{{.Status}}\\t{{.CPUPerc}}\\t{{.MemPerc}}" 2>/dev/null || echo "Docker daemon not accessible"
else
    echo "Docker: NOT INSTALLED"
fi

if command -v kubectl &> /dev/null; then
    echo "Kubernetes: kubectl FOUND"
elif [ -d "/etc/kubernetes" ]; then
    echo "Kubernetes: Configuration detected"
else
    echo "Kubernetes: NOT DETECTED"
fi
echo ""

echo "=== DIAGNOSTICS COMPLETE ==="
"""
    
    try:
        # Send SSM command
        response = ssm_client.send_command(
            InstanceIds=[instance_id],
            DocumentName='AWS-RunShellScript',
            Parameters={'commands': [diagnostic_script]},
            TimeoutSeconds=SSM_COMMAND_TIMEOUT,
            Comment='Automated diagnostic collection for performance alert'
        )
        
        command_id = response['Command']['CommandId']
        print(f"SSM Command ID: {command_id}")
        
        # Wait for command completion
        max_attempts = 12
        attempt = 0
        
        while attempt < max_attempts:
            time.sleep(5)
            attempt += 1
            
            try:
                result = ssm_client.get_command_invocation(
                    CommandId=command_id,
                    InstanceId=instance_id
                )
                
                status = result.get('Status', '')
                
                if status == 'Success':
                    return result.get('StandardOutputContent', '')
                elif status in ['Failed', 'Cancelled', 'TimedOut']:
                    print(f"SSM command failed with status: {status}")
                    return None
                    
            except ssm_client.exceptions.InvocationDoesNotExist:
                continue
        
        print("SSM command timed out")
        return None
        
    except Exception as e:
        print(f"Error executing SSM diagnostics: {str(e)}")
        return None


def analyze_diagnostics(diagnostic_output: str, metric_name: str) -> Dict:
    """
    Perform heuristic root cause analysis on diagnostic data.
    """
    analysis = {
        'primary_cause': 'Unknown',
        'contributing_factors': [],
        'recommendations': []
    }
    
    try:
        lines = diagnostic_output.split('\n')
        
        # Extract CPU processes
        cpu_processes = extract_top_processes(diagnostic_output, 'CPU')
        mem_processes = extract_top_processes(diagnostic_output, 'MEMORY')
        
        # Check for zombies
        has_zombies = 'No zombie processes detected' not in diagnostic_output
        
        # Check for swap usage
        swap_active = 'Filename' in diagnostic_output and 'Type' in diagnostic_output
        
        # Check environment
        is_docker = 'Docker: INSTALLED' in diagnostic_output
        is_k8s = 'kubectl FOUND' in diagnostic_output or 'Configuration detected' in diagnostic_output
        
        # CPU-specific analysis
        if 'CPU' in metric_name.upper():
            if cpu_processes and len(cpu_processes) > 0:
                top_process = cpu_processes[0]
                cpu_usage = float(top_process['cpu']) if top_process['cpu'] else 0
                
                if cpu_usage > 50:
                    analysis['primary_cause'] = f"Single runaway process: {top_process['command']} (PID {top_process['pid']}) consuming {cpu_usage}% CPU"
                    analysis['recommendations'].append(f"Investigate process {top_process['pid']} - may require restart or optimization")
                elif cpu_usage > 20 and len(cpu_processes) > 3:
                    analysis['primary_cause'] = "Multiple processes competing for CPU resources"
                    analysis['recommendations'].append("Review workload distribution and consider scaling horizontally")
                else:
                    analysis['primary_cause'] = "Distributed CPU load across multiple processes"
                    analysis['recommendations'].append("Consider vertical scaling (larger instance type)")
        
        # Memory-specific analysis
        elif 'MEM' in metric_name.upper() or 'MEMORY' in metric_name.upper():
            if mem_processes and len(mem_processes) > 0:
                top_process = mem_processes[0]
                mem_usage = float(top_process['mem']) if top_process['mem'] else 0
                
                command = top_process['command'].lower()
                
                if mem_usage > 30:
                    if 'java' in command:
                        analysis['primary_cause'] = f"Java process {top_process['pid']} consuming {mem_usage}% memory - possible heap misconfiguration or memory leak"
                        analysis['recommendations'].append("Review JVM heap settings (-Xmx, -Xms)")
                        analysis['recommendations'].append("Enable heap dump on OOM for analysis")
                    elif 'node' in command:
                        analysis['primary_cause'] = f"Node.js process {top_process['pid']} consuming {mem_usage}% memory - possible memory leak"
                        analysis['recommendations'].append("Enable Node.js heap snapshots and profile memory usage")
                    elif 'python' in command:
                        analysis['primary_cause'] = f"Python process {top_process['pid']} consuming {mem_usage}% memory - possible memory leak or large dataset in memory"
                        analysis['recommendations'].append("Profile Python application memory usage")
                    else:
                        analysis['primary_cause'] = f"Process {top_process['command']} (PID {top_process['pid']}) consuming excessive memory ({mem_usage}%)"
                else:
                    analysis['primary_cause'] = "Memory pressure from multiple processes"
                    analysis['recommendations'].append("Consider increasing instance RAM or optimizing applications")
        
        # Contributing factors
        if swap_active:
            analysis['contributing_factors'].append("Swap space is active - indicates RAM exhaustion")
            analysis['recommendations'].append("Monitor swap usage - excessive swapping degrades performance significantly")
        
        if has_zombies:
            analysis['contributing_factors'].append("Zombie processes detected - may indicate parent process issues")
            analysis['recommendations'].append("Investigate parent processes not reaping child processes")
        
        if is_docker:
            analysis['contributing_factors'].append("Docker environment detected")
            analysis['recommendations'].append("Review container resource limits (CPU/memory constraints)")
        
        if is_k8s:
            analysis['contributing_factors'].append("Kubernetes environment detected")
            analysis['recommendations'].append("Check pod resource requests/limits and HPA configuration")
        
        # Default recommendations
        if not analysis['recommendations']:
            analysis['recommendations'].append("Review application logs for errors or unusual activity")
            analysis['recommendations'].append("Check for recent deployments or configuration changes")
        
    except Exception as e:
        print(f"Error in root cause analysis: {str(e)}")
        analysis['primary_cause'] = 'Analysis failed - manual investigation required'
    
    return analysis


def extract_top_processes(output: str, process_type: str) -> List[Dict]:
    """
    Extract top processes from diagnostic output.
    """
    processes = []
    
    try:
        in_section = False
        for line in output.split('\n'):
            if f'TOP {process_type} PROCESSES' in line:
                in_section = True
                continue
            
            if in_section and line.strip() and not line.startswith('PID') and not line.startswith('==='):
                parts = line.split()
                if len(parts) >= 6:
                    processes.append({
                        'pid': parts[0],
                        'user': parts[1],
                        'cpu': parts[2],
                        'mem': parts[3],
                        'etime': parts[4],
                        'command': ' '.join(parts[5:])
                    })
            
            if in_section and line.startswith('===') and 'PROCESSES' not in line:
                break
                
    except Exception as e:
        print(f"Error extracting processes: {str(e)}")
    
    return processes[:5]


def format_ist_time(timestamp_str: str) -> str:
    """
    Convert UTC timestamp to IST.
    """
    try:
        utc_time = datetime.fromisoformat(timestamp_str.replace('Z', '+00:00'))
        ist_time = utc_time.replace(tzinfo=timezone.utc).astimezone(tz=None)
        return ist_time.strftime('%Y-%m-%d %H:%M:%S IST')
    except:
        return timestamp_str


def send_diagnostic_alert(alarm_data: Dict, instance_info: Dict, 
                         diagnostic_output: str, analysis: Dict):
    """
    Send formatted alert via SNS.
    """
    try:
        metric_type = 'CPU' if 'CPU' in alarm_data['metric_name'].upper() else 'Memory'
        subject = f"🚨 High {metric_type} Alert – {instance_info['instance_id']} ({instance_info['name']})"
        
        body = f"""
════════════════════════════════════════════════════════════════
🚨 EC2 PERFORMANCE ALERT - AUTOMATED ROOT CAUSE ANALYSIS
════════════════════════════════════════════════════════════════

ALERT SUMMARY
─────────────────────────────────────────────────────────────────
Alarm Name:       {alarm_data['alarm_name']}
Severity:         HIGH
Triggered:        {format_ist_time(alarm_data['timestamp'])}
Metric:           {alarm_data['metric_name']}
Threshold:        {alarm_data['threshold']}%
Status:           {alarm_data['state']}

AFFECTED INSTANCE
─────────────────────────────────────────────────────────────────
Instance ID:      {instance_info['instance_id']}
Instance Name:    {instance_info['name']}
Instance Type:    {instance_info['instance_type']}
Environment:      {instance_info['environment']}
Private IP:       {instance_info['private_ip']}
Public IP:        {instance_info['public_ip']}
Availability Zone: {instance_info['availability_zone']}
Current State:    {instance_info['state']}

ROOT CAUSE ANALYSIS (Auto-Generated)
─────────────────────────────────────────────────────────────────
⚠️  PRIMARY CAUSE (Probable):
{analysis['primary_cause']}
"""
        
        if analysis['contributing_factors']:
            body += "\n📊 CONTRIBUTING FACTORS:\n"
            for factor in analysis['contributing_factors']:
                body += f"   • {factor}\n"
        
        cpu_procs = extract_top_processes(diagnostic_output, 'CPU')
        if cpu_procs:
            body += "\n🔥 TOP CPU CONSUMERS:\n"
            body += "   PID       USER     %CPU  %MEM  ETIME    COMMAND\n"
            for proc in cpu_procs[:5]:
                body += f"   {proc['pid']:<9} {proc['user']:<8} {proc['cpu']:<5} {proc['mem']:<5} {proc['etime']:<8} {proc['command']}\n"
        
        mem_procs = extract_top_processes(diagnostic_output, 'MEMORY')
        if mem_procs:
            body += "\n💾 TOP MEMORY CONSUMERS:\n"
            body += "   PID       USER     %CPU  %MEM  ETIME    COMMAND\n"
            for proc in mem_procs[:5]:
                body += f"   {proc['pid']:<9} {proc['user']:<8} {proc['cpu']:<5} {proc['mem']:<5} {proc['etime']:<8} {proc['command']}\n"
        
        body += "\n✅ RECOMMENDED ACTIONS:\n"
        for i, rec in enumerate(analysis['recommendations'], 1):
            body += f"   {i}. {rec}\n"
        
        body += """
════════════════════════════════════════════════════════════════
FULL DIAGNOSTIC OUTPUT
════════════════════════════════════════════════════════════════
"""
        body += diagnostic_output
        
        body += f"""

════════════════════════════════════════════════════════════════
⚠️  DISCLAIMER
════════════════════════════════════════════════════════════════
This alert was auto-generated by AWS CloudWatch + Lambda automation.
Root cause analysis is probabilistic and based on heuristic pattern
matching. Manual verification is recommended before taking corrective
actions that may impact production services.

For assistance, contact your DevOps/SRE team.

System: AWS Automated Diagnostic Alert System v1.0
Generated: {datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M:%S UTC')}
════════════════════════════════════════════════════════════════
"""
        
        response = sns_client.publish(
            TopicArn=SNS_TOPIC_ARN,
            Subject=subject[:100],
            Message=body
        )
        
        print(f"Alert sent successfully. MessageId: {response['MessageId']}")
        
    except Exception as e:
        print(f"Error sending alert: {str(e)}")
        raise


def send_error_alert(alarm_data: Dict, error_message: str):
    """
    Send error notification when diagnostics fail.
    """
    try:
        subject = f"⚠️ Alert Processing Error – {alarm_data['instance_id']}"
        body = f"""
ERROR: Failed to process performance alert

Instance ID: {alarm_data['instance_id']}
Alarm: {alarm_data['alarm_name']}
Error: {error_message}
Timestamp: {alarm_data['timestamp']}

Manual investigation required.
"""
        
        sns_client.publish(
            TopicArn=SNS_TOPIC_ARN,
            Subject=subject,
            Message=body
        )
        
    except Exception as e:
        print(f"Error sending error alert: {str(e)}")