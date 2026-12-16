
# KernelGuard – Testing Documentation

## 1. Introduction

This folder contains testing scripts, test cases, and validation documents for the KernelGuard project.

The main purpose of testing is to verify that KernelGuard correctly monitors process activities, file operations, and network connections in a Linux environment.

## 2. Testing Environment

Testing is performed using Ubuntu 24.04 LTS inside Oracle VirtualBox.

| Component | Version |
|---|---|
| Operating System | Ubuntu 24.04 LTS |
| Linux Kernel | 7.0.0-44-generic |
| Python | 3.12.3 |
| GCC | 13.3.0 |
| BCC | Installed |
| Pytest | 7.4.4 |

## 3. Testing Objectives

The testing activities focus on:

- Verifying file-write monitoring.
- Checking process execution monitoring.
- Testing network connection monitoring.
- Verifying PID-based process isolation.
- Measuring monitoring latency.
- Checking security alerts and event logs.
- Performing regression testing.

## 4. Planned Test Cases

| Test ID | Test Description | Expected Result |
|---|---|---|
| TC01 | File-write monitoring | File-write activity should be detected and logged. |
| TC02 | Process execution monitoring | Process execution events should be monitored. |
| TC03 | Network connection monitoring | Outbound connection attempts should be detected. |
| TC04 | PID isolation | Events from unrelated processes should be filtered. |
| TC05 | Latency benchmark | Monitoring response time should be measured. |
| TC06 | Unauthorized execution simulation | The configured policy response should be verified. |
| TC07 | Regression testing | Existing functionality should continue working correctly. |

## 5. Testing Approach

Testing will be performed in the following stages:

### Week 1 – Environment Setup
- Prepare Ubuntu Linux environment.
- Install Python, GCC, Git, BCC, and kernel headers.
- Prepare the testing documentation.


