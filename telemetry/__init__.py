"""What the switches count, turned into the values that a model may see.

The same code calculates them while the controller runs and later from a recording, so a model never learns from values that the
live system would calculate in another way.

schema.py    the settings, the definition of every feature and column, and their version
counters.py  counters of two answers in a row -> what each conversation has done since
windows.py   conversations -> one row per switch, port, target and kind of protocol, with the features
openflow.py  the only file that knows OpenFlow: messages of a switch -> counters
frames.py    the format of a recording
feed.py      the part inside the controller. It only hands over copies and never waits
worker.py    a program of its own that records and calculates, so that the controller does not have to
"""
