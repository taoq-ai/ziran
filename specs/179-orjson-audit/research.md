# Reachability and decision

The remote SDK decodes server events and encodes graph inputs. For
PYSEC-2026-4405, the decoding call is exercised with bytearray or bytes and
the released-memoryview input was absent from the reviewed path. The default
CrewAI memory path uses LanceDB. LangSmith's reviewed tracing path is inactive
with tracing off.

The owner chose a 30-day revisit on 2026-12-14. The risk register records the
earlier publication trigger alongside the calendar deadline. CI tests enforce
the calendar deadline using UTC.
