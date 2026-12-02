"""Generate a user LaunchAgent in the project for an explicitly selected mode."""
import argparse
import os
import plistlib
from engine import DATA, ROOT

LABEL = 'local.vpn-scanner-pro.repository'

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--publish',action='store_true')
    args = parser.parse_args()
    os.umask(0o077)
    DATA.mkdir(mode=0o700,exist_ok=True)
    job = DATA/f'{LABEL}.plist'
    command = ['/usr/bin/python3','-B',str(ROOT/'scanner.py'),'daemon']
    if args.publish:
        command.append('--publish')
    settings = {'Label':LABEL, 'RunAtLoad':True,
                'KeepAlive':{'SuccessfulExit':False}, 'ThrottleInterval':30,
                'WorkingDirectory':str(ROOT),'ProgramArguments':command,
                'StandardOutPath':str(DATA/'launch.log'),'StandardErrorPath':str(DATA/'launch.error.log'),
                'ProcessType':'Background'}
    job.write_bytes(plistlib.dumps(settings))
    print(job)

if __name__ == '__main__':
    main()
