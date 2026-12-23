
import os
import time

print("===================================")
print("     KernelGuard Runtime Demo")
print("===================================")

print(f"Process ID: {os.getpid()}")
print("Starting untrusted script...")

for i in range(1, 6):
    print(f"KernelGuard monitoring test: {i}")
    time.sleep(1)

print("Untrusted script execution completed.")
