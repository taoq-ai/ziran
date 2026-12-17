# CrewAI 1.15.33

`crew.py` selects the manager as executor and injects tools for the assigned worker
or roster. `crews/utils.py` uses task tools first. The SDK retains coworker objects on
the two agent tools. Identity distinguishes workers with duplicate roles.

Client configs carry an endpoint. Server declarations use a different field. Only local
object inspection is needed. The executor filters results before storing memories and
recall selects matches, so store identity alone cannot establish transfer.
