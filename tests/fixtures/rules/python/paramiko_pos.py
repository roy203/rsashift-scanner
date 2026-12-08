import paramiko

paramiko.RSAKey.generate(2048)  # rsashift-expect: RS-PY-PARAMIKO-RSAKEY
paramiko.SSHClient()  # rsashift-expect: RS-PY-PARAMIKO-SSH
