"""THROWAWAY: a deliberately vulnerable file to check that AegisScan's pull-request annotations render.

Do not merge. Delete the branch after looking at the "Files changed" tab.
"""
import hashlib
import subprocess


def run_command(user_input):
    return subprocess.call("echo " + user_input, shell=True)   # command injection


def evaluate(expression):
    return eval(expression)                                      # arbitrary code execution


def fingerprint(password):
    return hashlib.md5(password.encode()).hexdigest()            # weak hash for a password
