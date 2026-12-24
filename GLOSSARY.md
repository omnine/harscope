# HAR Viewer

A desktop tool for inspecting HTTP traffic that was recorded earlier and saved as a HAR file.

## Language

**Capture**:
The complete recorded traffic held in one opened file.
_Avoid_: Archive, log, trace

**Session**:
One HTTP request together with its response, if it got one. A Capture is made up of Sessions.
_Avoid_: Request (when the pair is meant), transaction, call

**Entry**:
The raw HAR record that a Session is read from. Used only when discussing the file format itself.
_Avoid_: Using it as a synonym for Session
