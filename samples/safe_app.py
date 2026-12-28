# Sample safe app to verify zero false positives
task_name = "task-1"
disk_label = "disk-space-check-123456"
DEBUG = False
SSL_VERIFY = "requests.get('https://api.example.com', verify=True)"