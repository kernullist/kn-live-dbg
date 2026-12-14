"""Fixed pending-I/O fixture status and the shared terminal accounting rules."""
import ctypes as c

MAGIC = 0x4B50494F
VERSION = 7


class Status(c.Structure):
    _fields_ = [(n, c.c_uint32) for n in ('Magic', 'Version', 'Size', 'Stopping',
        'ArmedMode', 'OwnerPid', 'Connections', 'WorkerAlive', 'ActiveWorkers',
        'QueueDepth', 'LiveContexts', 'LiveInstances')] + [(n, c.c_uint64) for n in (
        'Created', 'Freed', 'LogicalCompleted', 'PreQueued', 'PreCompleted', 'PostCalled',
        'PostQueued', 'PostCompleted', 'PostDrained', 'PreCancelled', 'AllocFailed',
        'QueueFailed', 'OwnerRestores', 'InstanceStarts', 'InstanceCompletes',
        'BufferLocks', 'BufferLockFailures', 'Violations', 'RaceEntered', 'RaceCompleted',
        'RaceCancelSeen', 'RaceStopSeen', 'BeforeLowerEntered', 'BeforeLowerCompleted',
        'StaleLowerRejected', 'OtherReadSkipped', 'ArmedRemaining', 'BatchArms',
        'ManualTeardowns', 'UnloadTeardowns', 'RaceTeardownSeen', 'BeforeLowerCancelSeen',
        'BeforeLowerStopSeen', 'BeforeLowerTeardownSeen', 'TopologyGeneration', 'ArmedGeneration',
        'TopologyDisarms', 'GenerationLowerRejected', 'ArmDuringTeardownRejected', 'SetupDuringStopRejected',
        'TargetArmRejected', 'TargetWatchRetires', 'TargetExitGateEntered', 'TargetExitGateCompleted',
        'TargetExitGateStopSeen', 'TargetWatchProbes', 'TargetWatchStaleResults', 'WatchGateEntered',
        'WatchGateCompleted', 'WatchGateKind', 'WatchGateTargetPid', 'WatchGateGeneration', 'WatchGateStatus',
        'QueryStarted', 'QueryCompleted', 'QueryActive', 'QueryDenied', 'QueryGateEntered', 'QueryGateCompleted',
        'QueryReplyFailures')]


assert c.sizeof(Status) == 528


def fields(state):
    return {name: getattr(state, name) for name, _ in Status._fields_}


def balanced(state):
    return (state.LiveContexts == state.ActiveWorkers == state.QueueDepth == state.Violations == 0
        and state.Created == state.Freed == state.LogicalCompleted
        and state.PreQueued == state.PreCompleted and state.PostQueued == state.PostCompleted
        and state.RaceEntered == state.RaceCompleted and state.BeforeLowerEntered == state.BeforeLowerCompleted
        and state.TargetExitGateEntered == state.TargetExitGateCompleted
        and state.WatchGateEntered == state.WatchGateCompleted
        and state.QueryGateEntered == state.QueryGateCompleted)


def final_balanced(state):
    # A live query snapshot includes itself. Only the post-unregister ledger
    # can require that all registered query callbacks have returned.
    return balanced(state) and state.QueryActive == 0 and state.QueryStarted == state.QueryCompleted


def unregistered(state):
    return (state.Magic == MAGIC and state.Version == VERSION and state.Size == c.sizeof(Status)
            and final_balanced(state) and state.Stopping == 1 and state.WorkerAlive == state.LiveInstances
            == state.Connections == state.OwnerPid == state.ArmedMode == state.ArmedRemaining == state.ArmedGeneration == 0
            and state.InstanceStarts == state.InstanceCompletes)
