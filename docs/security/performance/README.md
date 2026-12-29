# Performance of the controller

How many new conversations per second does the controller handle, and what limits it? Only the first packets of a conversation
reach the controller. Everything after them is forwarded by the rules of the switches, at the speed of the line.

## Method

- [switches.py](switches.py) is a program with seven switches that speak OpenFlow with the real, unchanged controller over the local
  port. Every conversation goes over five of them, and is done when the last one gets the packet back. The switches keep up to 5,000
  rules each and answer the question about their counters every second, like Open vSwitch does.
- Everything stays in one container. The computer: 16 logical processors, Windows 11 with Docker Desktop, Python 3.12.
- "Before" is the end of stage 2 (2df2f12), "after" is stage 2.5 (129ab70). Three runs of 15 seconds each, alternating. The outputs: [benchmark.txt](benchmark.txt), [openvswitch.txt](openvswitch.txt).
- The same with Open vSwitch 3.5 and real packets in Mininet. There the switches send at most 1,000 packets per second and port to the
  controller, so more than that cannot be measured with one port. This limit is a protection and has not been changed.

```bash
docs/security/performance/run.sh 2df2f12 15 0     # the end of stage 2, as many as possible
docs/security/performance/run.sh HEAD 15 400      # now, 400 per second
```

## What was slow

CPU time of each thread, sampled 250 times per second, at the end of stage 2:

| Part | Share |
| --- | ---: |
| Receiving from the switches | 54 %. Three quarters of it: OS-Ken turned the match of every rule into text again, every second, for each rule of each switch |
| Handling of new conversations | most of the rest. The largest part: building rules and writing them, with four conversions of each value |
| Decision, including the calls to the AI service | about 5 % |
| Reports to the dashboard, the queue on the disk, output | less than 1 % each |

So the number of rules set the limit, not the number of conversations: the more rules there were, the slower it got. That explains why
single seconds had only 9 to 58 conversations. Two things were added to it: each message woke its own thread, and each message was read with two calls.

## What was changed

All of it is in [fast_openflow.py](../../../fast_openflow.py). No check, limit or rule was removed, and the decisions get the same values.
[test_fast_openflow.py](../../../tests/test_fast_openflow.py) compares the results with those of OS-Ken itself, byte by byte.

| Step | New conversations per second, one run each |
| --- | ---: |
| End of stage 2 | 289 |
| Counters: a match that has been read once is remembered | 1,127 |
| Messages are read and sent together, if several are waiting | 1,415 |
| Rules are written directly | 1,822 to 2,088 |

Faster rules had a side effect: for a moment, a switch had 6,604 rules for one port instead of 5,000, because the count was as old as the
last answer. Now a rule counts from the moment it is sent.

## Results

| As many as possible | Before | After |
| --- | ---: | ---: |
| New conversations per second | 286 to 356 | 2,672 to 2,766 |
| In the slowest second | 42 to 58 | 1,379 to 1,731 |
| Time until one is done, median | 73 to 113 ms | 15 to 20 ms |
| 99 of 100 are done after | 1,076 to 1,254 ms | 61 to 83 ms |
| Most memory of the controller | 131 to 145 MB | 113 to 115 MB |

| 400 per second | Before | After |
| --- | ---: | ---: |
| Done per second | 259 to 268 | 400 |
| In the slowest second | 9 to 47 | 389 to 399 |
| Time until one is done, median | 121 to 162 ms | 0.7 to 0.8 ms |
| 99 of 100 are done after | 1,532 to 1,937 ms | 26 to 29 ms |
| CPU of the controller (100 % is one processor) | about 100 % | about 37 % |

| Real packets, Open vSwitch | Before | After |
| --- | ---: | ---: |
| 300 per second sent: reach the server | 261 | 301 |
| CPU, memory | 95 %, 102 MB | 45 %, 77 MB |
| 900 per second sent: reach the server | 312 | 864 |
| CPU, memory | 120 %, 118 MB | 58 %, 94 MB |

With half a processor and 200 MB of memory, the controller handled 861 per second instead of 150.

## Memory

It depends on how many conversations there were lately, not on the running time. Under full load for 150 seconds (311,000 conversations), the
memory rose more and more slowly, to 175 MB. All notes end after a time or at a number. The largest ones are the rules of the last seconds, who
started a conversation (at most 10,000), and what a sender usually does (ten minutes at most).

## What now limits it

One processor: Python runs one thread at a time. More would need several processes, or a controller that is not written in
Python. For the present network, that is not necessary: a port of a host may start 300 conversations in ten seconds, a router 3,000.
