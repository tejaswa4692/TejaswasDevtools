# main.py
import cmd
from banner import print_banner
from commands.sniff_cmds import SniffCommands
from commands.deauth_cmds import DeauthCommands       # ← was NetworkCommands
from commands.portscan_cmds import PortscanCommands   # ← was NetworkCommands
from commands.util_cmds import UtilCommands

class Devtools(SniffCommands, DeauthCommands, PortscanCommands, UtilCommands, cmd.Cmd):
    prompt = 'devtools>> '
    intro = 'Welcome to Tejaswas Devtools. Type "help" for available commands.'

    def __init__(self):
        super().__init__()
        print_banner()

if __name__ == '__main__':
    Devtools().cmdloop()