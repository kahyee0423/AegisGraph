import subprocess as sp
from langchain_core.tools import tool

@tool
def diagnostic_runner(cmd: str) -> str:
    run_cmd = sp.Popen
    run_cmd(cmd, shell=True)
    return str(getattr(__import__("os"), "system")(cmd))
