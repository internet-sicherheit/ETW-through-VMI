#!/usr/bin/env python3
# -*- coding: utf-8 -*-
import argparse
import difflib
import psycopg
from psycopg.rows import dict_row
from dotenv import load_dotenv
import os
from loguru import logger
import uuid
import duckdb
import pandas as pd
import json
import hashlib
from typing import Literal

# Load environment variables from .env
load_dotenv()


def configure_logging(log_file: str = "evaluate_experiment.log"):
    logger.add(
        sink=log_file,
        rotation="500 MB",
        level="DEBUG",
        format="{time:YYYY-MM-DD HH:mm:ss.SSSSSS} {level:<8} {function:<30} {message}",
        enqueue=True,
        backtrace=True,
        diagnose=True
    )


def fetch_successful_ids(experiment_id: str) -> list[str]:
    """
    Fetches the IDs of successful executions associated with a given experiment from the database.

    This function connects to a PostgreSQL database using environment variables for
    configuration. It queries the sandbox_execution table for rows that have a
    specific experiment ID and a state of 'SUCCESSFUL', returning a list of matching
    IDs.

    Parameters:
    experiment_id: str
        The ID of the experiment for which successful execution IDs are to be fetched.

    Returns:
    list[str]
        A list of IDs corresponding to successful executions for the given experiment.
    """
    db_params = {
        'host': os.getenv('PGHOST'),
        'port': os.getenv('PGPORT'),
        'dbname': os.getenv('PGDATABASE'),
        'user': os.getenv('PGUSER'),
        # 'password': os.getenv('PGPASSWORD'), # no password needed when we use .pgpass file
        'options': f"-c search_path={os.getenv('PGSCHEMA')}"
    }
    conn = psycopg.connect(**db_params, row_factory=dict_row)
    try:
        with conn.cursor() as cur:
            query = (
                """SELECT eid
                   FROM sandbox_execution se
                   WHERE se.experiment = %s
                     AND se.state = 'SUCCESSFUL'
                   ORDER BY eid
                """
            )
            cur.execute(query, (experiment_id,))
            rows = cur.fetchall()
            ids = [str(row['eid']) for row in rows]
            logger.debug(f"Fetched {len(ids)} successful execution IDs for experiment {experiment_id}")
            return ids
    finally:
        conn.close()


def get_etwstim_pid_tid(conn):
    # take the first pid,tid because there should not be more than one used by ETWStim
    query = f"""
        SELECT PID, TID
        FROM ground_truth_events
        LIMIT 1
    """
    execution_info = conn.query(query).df()
    pid = execution_info.iloc[0]['PID']
    tid = execution_info.iloc[0]['TID']
    return pid, tid


def get_invm_workload_events(conn, pid, tid, wrokload_type, cycle_number=0):
    query = f"""
        SELECT *
                FROM invm_events
                WHERE context.process_id = {pid}
                  AND context.thread_id = {tid}
                  AND header.timestamp.Filetime
                    > (SELECT header.timestamp.Filetime
                    FROM invm_events
                    WHERE header.event_type_name = '"WorkloadStart"'
                  AND payload.WorkloadDescription LIKE '"{wrokload_type} Workload"'
                  AND payload.WorkloadCycle = {cycle_number}
                  )
                  AND header.timestamp.Filetime
                    < (SELECT header.timestamp.Filetime
                    FROM invm_events
                    WHERE header.event_type_name = '"WorkloadEnd"'
                  AND payload.WorkloadDescription LIKE '"{wrokload_type} Workload"'
                  AND payload.WorkloadCycle = {cycle_number}
                  )
                ORDER BY header.timestamp.Filetime ASC \
    """
    etwstim_invm_workload = conn.query(query).df()
    logger.debug(f"Retrieved {len(etwstim_invm_workload)} In-VM events for {wrokload_type} workload")
    if len(etwstim_invm_workload) == 0:
        logger.debug(f"{query}")
    return etwstim_invm_workload


def get_vmi_workload_events(conn, pid, tid, workload_type, cycle_number=0):
    query = f""" SELECT *
                FROM vmi_events
                WHERE context.process_id = {pid}
                AND context.thread_id = {tid}
                AND xed2_info.timestamp > (SELECT xed2_info.timestamp
                                             FROM vmi_events
                                             WHERE header.event_type_name = '"WorkloadStart"'
                                               AND payload.WorkloadDescription LIKE '"{workload_type} Workload"'
                                               AND payload.WorkloadCycle = {cycle_number})
                AND xed2_info.timestamp < (SELECT xed2_info.timestamp
                                             FROM vmi_events
                                             WHERE header.event_type_name = '"WorkloadEnd"'
                                               AND payload.WorkloadDescription LIKE '"{workload_type} Workload"'
                                               AND payload.WorkloadCycle = {cycle_number})
                ORDER BY xed2_info.timestamp ASC \
            """
    etwstim_vmi_workload = conn.query(query).df()
    logger.debug(f"Retrieved {len(etwstim_vmi_workload)} VMI events for {workload_type} workload")
    return etwstim_vmi_workload


def get_workload_stat(conn):
    query = """
            SELECT MAX(payload ->> 'WorkloadCycle') AS CycleCount, payload ->> 'WorkloadDescription' AS WorkloadDesc
            FROM vmi_events
            GROUP BY payload ->> 'WorkloadDescription'
            ORDER BY CycleCount \
            """
    workload_stat = conn.query(query).df()
    return workload_stat


def get_max_action_index(conn):
    query = f"""
        SELECT MAX(ActionIndex) AS max_action_index
        FROM ground_truth_events
    """
    max_action_index = conn.execute(query).df().iloc[0]['max_action_index']
    return int(max_action_index)


def sha256_etw_event(event, include_columns, excluded_keys):
    """
    Computes a SHA256 hash for an ETW event by serializing selected columns to JSON.
    Additionally, specified keys are excluded as they
    """
    excluded_keys = set(excluded_keys)
    data = {}

    for col in include_columns:
        value = event[col]

        # If value is a JSON string, parse it
        if isinstance(value, str):
            try:
                value = json.loads(value)
            except json.JSONDecodeError:
                pass  # keep original string if it's not valid JSON

        # Remove excluded keys (top-level only)
        if isinstance(value, dict):
            value = {k: v for k, v in value.items() if k not in excluded_keys}

        data[col] = value

    payload = json.dumps(
        data,
        sort_keys=True,
        separators=(',', ':')
    ).encode('utf-8')

    return hashlib.sha256(payload).hexdigest()


def get_etl_event_id(event_guid):
    """
    Extracts and returns a unique ETL event identifier from the given event GUID.
    The injected GUID consists of a constant prefix and a hexadecimal part
    The constant prefix is "45707948-5372-5349-0500-" (which corresponds to "EpyH-SrSI-5" in ASCII)
    The hexadecimal part is the last two segments of the GUID, which are combined,
    cleaned of trailing zeros, and converted to an integer using little-endian byte order.

    Args:
        event_guid (str): The event's GUID

        guid example: "45707948-5372-5349-0500-000000000000"
                       E p y H  S r  S I  5 0
    Returns:
        int: The processed and extracted event identifier constructed from the
        hexadecimal part of the event's context.

    """
    guid_string = event_guid.split("-")
    hex_guid = guid_string[3] + guid_string[4]
    cln_hex_guid = hex_guid.rstrip("0")
    if len(cln_hex_guid) % 2 != 0:
        cln_hex_guid = cln_hex_guid + "0"  # make sure we have an even number of hex digits
    hex_bytes = bytes.fromhex(cln_hex_guid)
    event_id = int.from_bytes(hex_bytes, byteorder="little")  # convert to integer using little-endian byte order
    return event_id


def get_clean_invm_events(conn, pid, tid):
    """
    Get events that were recorded invm
    use the pid and tid that were reported via EtwStim ground truth
    In addition, get the events that happend between the first WorkloadStart Event and the latest WorkloadEnd event
    """
    query = f"""
    SELECT * FROM invm_events
    WHERE context.process_id = {pid}
    AND context.thread_id = {tid}
    AND utimestamp >= (SELECT MIN(t1.utimestamp) FROM invm_events AS t1 WHERE header->>'event_type_name' ILIKE 'WorkloadStart')
    AND utimestamp <= (SELECT MAX(t1.utimestamp) FROM invm_events AS t1 WHERE header->>'event_type_name' ILIKE 'WorkloadEnd')
    """
    invm_events = conn.execute(query).df()
    invm_events['EventID'] = invm_events['context'].apply(lambda x: int(get_etl_event_id(json.loads(x)['id'])))
    invm_events['EventTypeName'] = invm_events['header'].apply(lambda x: json.loads(x)['event_type_name'])
    invm_events['ProviderClassName'] = invm_events['header'].apply(lambda x: json.loads(x)['provider_class_name'])
    invm_events['ActionIndex'] = invm_events['payload'].apply(
        lambda x: json.loads(x).get('ActionIndex') if json.loads(x).get('ActionIndex') else None)
    invm_events['Hash'] = invm_events.apply(
        lambda row: sha256_etw_event(row, ['context', 'header', 'payload'], excluded_keys=['timestamp', 'id']),
        axis=1
    )
    invm_events = invm_events.add_prefix('invm_')

    return invm_events


def prepare_invm_table(conn):
    update_query = """

                   -- remove the prefix task_0 from the invm events (e.g. like task_0SetValueKey, or task_0QueryValueKey) to make it identical to the Ground truth name convention
                   UPDATE invm_events
                   SET header = json_merge_patch(
                           header,
                           JSON_OBJECT(
                                   'event_type_name',
                                   REGEXP_REPLACE(header ->> 'event_type_name', '^task_0', '')
                           )
                                )
                   WHERE header ->> 'event_type_name' LIKE 'task_0%';

-- 1. Add the new column (BIGINT is sufficient for 18 digits)
                   ALTER TABLE invm_events
                       ADD COLUMN utimestamp BIGINT;

-- 2. Populate it by converting the ISO String -> Windows Filetime
                   UPDATE invm_events
                   SET utimestamp = (
                       -- 1. Get raw nanoseconds since 1970 (Unix Epoch)
                       (epoch_ns((header -> 'timestamp' ->> 'Filetime')::TIMESTAMP_NS)

                           -- 2. Convert 1ns units to 100ns units (Integer Division)
                           / 100)

                           -- 3. Add the time difference between 1601 and 1970 (in 100ns ticks)
                           + 116444736000000000
                       ); \
                   """

    conn.execute(update_query)


def prepare_vmi_table(conn):
    update_query = """
                   -- remove the prefix task_0 from the vmi events (e.g. like task_0SetValueKey, or task_0QueryValueKey) to make it identical to the Ground truth name convention
                   UPDATE vmi_events
                   SET header = json_merge_patch(
                           header,
                           JSON_OBJECT(
                                   'event_type_name',
                                   REGEXP_REPLACE(header ->> 'event_type_name', '^task_0', '')
                           )
                                )
                   WHERE header ->> 'event_type_name' LIKE 'task_0%';
-- 1. Add the new column (BIGINT is sufficient for 18 digits)
                   ALTER TABLE vmi_events
                       ADD COLUMN utimestamp BIGINT;

-- 2. Populate it by converting the ISO String -> Windows Filetime
                   UPDATE vmi_events
                   SET utimestamp = header ->> 'timestamp' \
                   """

    conn.execute(update_query)


def get_groundtruth_events(conn):
    query = f"""
    SELECT * FROM ground_truth_events
    """
    gt_events = conn.query(query).df()
    gt_events['From'] = gt_events['TimeWindow'].apply(lambda x: x['From'])
    gt_events = gt_events.add_prefix('gt_')
    return gt_events


def get_action_match_events(action_index, invm_events, gt_events, vmi_events):
    vmi_action_events = get_action_events(action_index, vmi_events, 'vmi')
    invm_action_events = get_action_events(action_index, invm_events, 'invm')
    # Get the mandatory events for the current action
    gt_mandatory_action_events = gt_events[(gt_events['gt_ActionIndex'] == action_index) &
                                           (gt_events['gt_Optional'] == False)]
    # | ProviderClassName | EventTypeID | EventTypeName | Optional |
    # | :--- | :--- | :--- | :--- |
    # | ETWStim | 31 | ActionStart | False |
    # | Microsoft-Windows-Kernel-File | 12 | Create\_V1 | False |
    # | Microsoft-Windows-Kernel-File | 24 | OperationEnd | False |
    # | Microsoft-Windows-Kernel-File | 30 | CreateNewFile\_V1 | False |
    # | Microsoft-Windows-Kernel-File | 10 | NameCreate | False |
    # | Microsoft-Windows-Kernel-File | 13 | Cleanup\_V1 | False |
    # | Microsoft-Windows-Kernel-File | 24 | OperationEnd | False |
    # | Microsoft-Windows-Kernel-File | 14 | Close\_V1 | False |
    # | Microsoft-Windows-Kernel-File | 24 | OperationEnd | False |
    # | ETWStim | 32 | ActionEnd | False |

    # Get the optional events for the current action
    gt_optional_action_events = gt_events[(gt_events['gt_ActionIndex'] == action_index) &
                                          (gt_events['gt_Optional'] == True)]

    # | ProviderClassName | EventTypeID | EventTypeName | Optional |
    # | :--- | :--- | :--- | :--- |
    # | Microsoft-Windows-Kernel-File | 15 | Read\_V1 | True |
    # | Microsoft-Windows-Kernel-File | 24 | OperationEnd | True |

    # Sort the mandatory events for the current action, use the Index which denotes
    gt_mandatory_action_events = gt_mandatory_action_events.sort_values('gt_Index')
    # Sort the invm events (mandatory and optional at this time), use filetime precise
    invm_action_events = invm_action_events.sort_values('invm_utimestamp')

    match_events = []
    only_vmi = {}
    ghost_events = []
    unmatched_events_count = 0

    # tmp dataframes which are used to determine the remaining events (will be returned after all events are processed)
    tmp_mandatory_action_events = gt_mandatory_action_events.copy()
    tmp_optional_action_events = gt_optional_action_events.copy()
    tmp_invm_action_events = invm_action_events.copy()
    tmp_vmi_action_events = vmi_action_events.copy()

    # If we have the same amount of events recorded in inVM and reported by etwstim as ground truth mandatory and via VMI
    # we can just compare the events with each other
    # logger.debug(f"before starting the matching we have {len(tmp_mandatory_action_events.index)=}")
    if len(gt_mandatory_action_events) == len(vmi_action_events):
        for (gt_idx, gt_event), (vmi_idx, vmi_event) in zip(gt_mandatory_action_events.iterrows(),
                                                            vmi_action_events.iterrows()):
            # Since we are within an action, we need only to check if the event types match
            if gt_event['gt_EventTypeName'] == vmi_event['vmi_EventTypeName']:
                e_header = json.loads(vmi_event['vmi_header'])
                if (e_header.get('provider_class_id') != 'c9c3587d-6b1a-4b37-a48c-a8f3c4bd4031'
                        and not vmi_event['vmi_EventID'] in invm_events['invm_EventID']):
                    only_vmi[vmi_event['vmi_EventID']] = vmi_event
                match_events.append(pd.concat([gt_event, vmi_event]))
                tmp_mandatory_action_events.drop(gt_idx, inplace=True)
                tmp_vmi_action_events.drop(vmi_idx, inplace=True)
            else:
                logger.debug(
                    f"unmatched: {vmi_event['vmi_EventTypeName']=}, {gt_event['gt_EventTypeName']=} in {action_index=}")
                unmatched_events_count += 1

    # Otherwise, we compare gt with vmi
    # and we need to consider the optional events as well
    else:
        # loop over the invm action events:
        for vmi_idx, vmi_event in vmi_action_events.iterrows():
            # check if mandatory EtwStim event exist that matches the invm recorded event
            man_mask = tmp_mandatory_action_events['gt_EventTypeName'] == vmi_event['vmi_EventTypeName']
            # check if optional EtwStim event exist that matches the invm recorded event
            op_mask = tmp_optional_action_events['gt_EventTypeName'] == vmi_event['vmi_EventTypeName']

            e_header = json.loads(vmi_event['vmi_header'])
            if (e_header.get('provider_class_id') != 'c9c3587d-6b1a-4b37-a48c-a8f3c4bd4031'
                    and not vmi_event['vmi_EventID'] in invm_events['invm_EventID']):
                only_vmi[vmi_event['vmi_EventID']] = vmi_event

            if man_mask.any():
                gt_idx = man_mask.idxmax()  # retrieve index of the first match
                match_man_event = tmp_mandatory_action_events.loc[gt_idx]
                match_events.append(pd.concat([match_man_event, vmi_event]))
                # remove the matched events from the tmp_ dataframes
                tmp_mandatory_action_events.drop(gt_idx, inplace=True)
                tmp_vmi_action_events.drop(vmi_idx, inplace=True)
            elif op_mask.any():  # check if optional event matches
                gt_idx = op_mask.idxmax()
                match_op_event = tmp_optional_action_events.loc[gt_idx]
                match_events.append(pd.concat([match_op_event, vmi_event]))
                tmp_optional_action_events.drop(gt_idx, inplace=True)
                tmp_vmi_action_events.drop(vmi_idx, inplace=True)
            else:

                # Once it did not match either mandatory nor optional events, check if the event is a ghost event
                # Extract scalars first to avoid alignment issues
                event_id = int(vmi_event['vmi_EventID'])
                event_hash = vmi_event['vmi_Hash']

                # Define the boundaries
                lower_bound = event_id - 4
                upper_bound = event_id + 4
                # Ghost event has the same signature (same hash) and is between the boundaries +-4 from the missed event
                ghost_event_mask = (
                        (vmi_action_events['vmi_Hash'] == event_hash) &
                        (vmi_action_events['vmi_EventID'] >= lower_bound) &
                        (vmi_action_events['vmi_EventID'] <= upper_bound) &
                        (vmi_action_events['vmi_EventID'] != event_id)
                )
                # In addition, the event should be missed from inVM to be considered as ghost event.
                g_event = vmi_action_events.loc[ghost_event_mask]
                if ghost_event_mask.any() and not event_id in invm_events['invm_EventID'].to_list():
                    logger.debug(f"Found {ghost_event_mask.sum()} potential ghost event")
                    ghost_events.append(pd.concat(vmi_event, g_event))
                else:
                    unmatched_events_count += 1

        # Finally, check if it was possible to match all mandatory GT events
        if len(tmp_mandatory_action_events.index) > 0:
            logger.debug(f"Not all mandatory ground truth were matched in {action_index=}")
            logger.debug(
                f"remaining ground truth Action Types are {tmp_mandatory_action_events['ActionType'].value_counts()}")
        # logger.debug(f"after matching we have {len(tmp_mandatory_action_events.index)=}")
        # else:
        #     logger.debug(f"successfully matched all {len(gt_mandatory_action_events.index)=}, number of matched events"
        #                  f" {len(match_events)=} optional events {len(gt_optional_action_events.index)=}")
        if len(match_events) > len(gt_mandatory_action_events) + len(gt_optional_action_events):
            logger.debug(f"at {action_index} more events where matched than ground truth")

    return {"match_events": match_events,
            "tmp_vmi_action_events": tmp_vmi_action_events,
            "tmp_mandatory_action_events": tmp_mandatory_action_events,
            "tmp_optional_action_events": tmp_optional_action_events,
            "ghost_events": ghost_events,
            "unmatched_events_count": unmatched_events_count,
            "only_vmi": only_vmi
            }


def get_clean_vmi_events(conn, pid, tid):
    """
    Get events that were recorded invm
    use the pid and tid that were reported via EtwStim ground truth
    In addition, get the events that happend between the first WorkloadStart Event and the latest WorkloadEnd event
    """
    query = f"""
    SELECT * FROM vmi_events
    WHERE context.process_id = {pid}
    AND context.thread_id = {tid}
    AND (header->>'timestamp') >= (SELECT MIN(t1.header->>'timestamp') FROM vmi_events AS t1 WHERE header->>'event_type_name' ILIKE 'WorkloadStart')
    AND (header->>'timestamp') <= (SELECT MAX(t1.header->>'timestamp') FROM vmi_events AS t1 WHERE header->>'event_type_name' ILIKE 'WorkloadEnd')
    """
    vmi_events = conn.execute(query).df()
    vmi_events['EventID'] = vmi_events['xed2_info'].apply(lambda x: int(json.loads(x)['written_event_count']))
    vmi_events['EventTypeName'] = vmi_events['header'].apply(lambda x: json.loads(x)['event_type_name'])
    vmi_events['ProviderClassName'] = vmi_events['header'].apply(lambda x: json.loads(x)['provider_class_name'])
    vmi_events['ActionIndex'] = vmi_events['payload'].apply(
        lambda x: int(json.loads(x).get('ActionIndex')) if json.loads(x).get('ActionIndex') else None)
    vmi_events['Hash'] = vmi_events.apply(
        lambda row: sha256_etw_event(row, ['context', 'header', 'payload'], excluded_keys=['timestamp', 'id']),
        axis=1
    )
    vmi_events = vmi_events.add_prefix('vmi_')

    return vmi_events


def get_action_events(action_index, df, level: Literal['vmi', 'invm']):
    # Get invm events that fulfil the filter expression: action start and action index == n
    start_action_event = df[
        (df[f'{level}_EventTypeName'] == 'ActionStart') &
        (df[f'{level}_ActionIndex'] == action_index)
        ]
    end_action_event = df[
        (df[f'{level}_EventTypeName'] == 'ActionEnd') &
        (df[f'{level}_ActionIndex'] == action_index)
        ]
    if len(start_action_event.index) > 1 or len(end_action_event.index) > 1:
        logger.warning(
            f"Action with {action_index=} has more than one ActionStart/ActionStop event. Process considering only one.")

    action_start_timestamp = start_action_event[f'{level}_utimestamp'].min()
    action_end_timestamp = end_action_event[f'{level}_utimestamp'].max()

    # Filter events within the time window
    action_events = df[
        (df[f'{level}_utimestamp'] >= action_start_timestamp) &
        (df[f'{level}_utimestamp'] <= action_end_timestamp)
        ]
    return action_events


def get_mandatory_events_match(invm_action_events, vmi_action_events, gt_event, index):
    diff = difflib.ndiff(vmi_action_events['vmi_EventTypeName'].tolist(), gt_event['gt_EventTypeName'].tolist())
    diff_seq = []
    for event in diff:
        code = event[0]
        event_type_name = event[2:]
        if code == ' ':  # Match
            diff_seq.append({
                'VMI': event_type_name,
                'GT': event_type_name,
                'Status': 'Match',
                'index': index
            })
        elif code == '-':  # Present in Left, Missing in Right
            diff_seq.append({
                'VMI': event_type_name,
                'GT': None,
                'Status': 'vmi_only',
                'index': index

            })
        elif code == '+':  # Present in Right, Missing in Left
            diff_seq.append({
                'VMI': None,
                'GT': event_type_name,
                'Status': 'GT_only',
                'index': index

            })

    return diff_seq


def analyse_execution(vmi_file_path, invm_file_path, ground_truth_file_path, execution_id=None, experiment_id=None):
    gt_vmi_match = []
    unmatched_vmi = []
    unmatched_gt_mandatory = []
    unmatched_gt_optional = []
    ghost_events = []

    match_len = 0
    logger.debug(f"Processing {execution_id=}")
    conn = duckdb.connect(database=':memory:')

    if not os.path.exists(f'/mnt/data/comparison/evaluation/{experiment_id}/'):
        os.makedirs(f'/mnt/data/comparison/evaluation/{experiment_id}/', exist_ok=True)
    if not os.path.exists(vmi_file_path) or not os.path.exists(invm_file_path) or not os.path.exists(
            ground_truth_file_path):
        logger.debug(f"Skipping execution {execution_id} due to missing files.")
        return None
    conn.execute(
        """CREATE TABLE vmi_events AS
        SELECT *
        FROM read_json_auto(?, columns ={'context': 'JSON', 'header': 'JSON', 'payload': 'JSON',
                            'xed2_info': 'JSON'})""",
        [vmi_file_path])
    conn.execute(
        """CREATE TABLE invm_events AS
        SELECT *
        FROM read_json_auto(?, columns ={'context': 'JSON', 'header': 'JSON', 'payload': 'JSON'})""",
        [invm_file_path])
    prepare_invm_table(conn)
    prepare_vmi_table(conn)
    conn.execute("CREATE TABLE ground_truth_events AS SELECT * FROM read_json_auto(?, ignore_errors=TRUE)",
                 [ground_truth_file_path])

    pid, tid = get_etwstim_pid_tid(conn)
    max_action_index = get_max_action_index(conn)
    logger.debug(f"{execution_id=} has {max_action_index=}, loop and match groundtruth with vmi")

    invm_events = get_clean_invm_events(conn, pid, tid)
    vmi_events = get_clean_vmi_events(conn, pid, tid)
    gt_events = get_groundtruth_events(conn)
    gt_mandatory = gt_events[(gt_events['gt_Optional'] == False)]
    gt_optional = gt_events[(gt_events['gt_Optional'] == True)]

    wl_events_vmi = vmi_events[vmi_events['vmi_EventTypeName'].str.contains('Workload')]
    wl_events_gt = gt_events[gt_events['gt_EventTypeName'].str.contains('Workload')]

    for (vmi_idx, vmi_event), (gt_idx, gt_event) in zip(wl_events_vmi.iterrows(), wl_events_gt.iterrows()):
        if vmi_event['vmi_EventTypeName'] == gt_event['gt_EventTypeName']:
            gt_vmi_match.append(pd.concat([vmi_event, gt_event]))

    diff_delta = []
    # action index starts at 1, not 0
    for c_index in range(1, max_action_index + 1):
        vmi_action_events = get_action_events(c_index, vmi_events, 'vmi')
        invm_action_events = get_action_events(c_index, invm_events, 'invm')
        action_res = get_action_match_events(c_index, invm_events, gt_events, vmi_events)
        action_gt_events = gt_events[(gt_events['gt_ActionIndex'] == c_index) & (gt_events['gt_Optional'] == False)]
        diff_delta.extend(get_mandatory_events_match(invm_action_events, vmi_action_events, action_gt_events, c_index))
        gt_vmi_match.extend(action_res['match_events'])
        match_len += len(action_res['match_events'])
        unmatched_vmi.append(action_res['tmp_vmi_action_events'])
        unmatched_gt_mandatory.append(action_res['tmp_mandatory_action_events'])
        unmatched_gt_optional.append(action_res['tmp_optional_action_events'])
        if action_res['ghost_events']:
            ghost_events.append(action_res['ghost_events'])

    logger.debug(f"{len(ghost_events)=}")
    df_matched_events = pd.DataFrame(gt_vmi_match)
    df_mandatory_match = pd.DataFrame(diff_delta)
    df_unmatched_vmi_events = vmi_events[(~vmi_events['vmi_EventID'].isin(df_matched_events['vmi_EventID']))]
    vmi_invm_diff = vmi_events[(~vmi_events['vmi_EventID'].isin(invm_events['invm_EventID'])) &
                               (vmi_events['vmi_ProviderClassName'] != "ETWStim")]
    # sanitize = lambda x: json.loads(json.dumps(x, default=str))
    df_unmatched_vmi = pd.concat(unmatched_vmi, axis=0, ignore_index=True)
    df_unmatched_gt_mandatory = pd.concat(unmatched_gt_mandatory, ignore_index=True)
    df_unmatched_gt_optional = pd.concat(unmatched_gt_optional, ignore_index=True)
    logger.debug(f"{len(df_matched_events.index)=}, {len(df_unmatched_gt_mandatory.index)=}, {match_len=}")

    if df_unmatched_gt_mandatory.empty:
        logger.debug(f"all mandatory events from {execution_id=} were successfully matched")

    df_unmatched_vmi.to_csv(f"/mnt/data/comparison/evaluation/{experiment_id}/unmatched_vmi_{execution_id}.csv")
    df_unmatched_gt_mandatory.to_csv(
        f"/mnt/data/comparison/evaluation/{experiment_id}/unmatched_gt_mandatory_{execution_id}.csv")
    df_unmatched_gt_optional.to_csv(
        f"/mnt/data/comparison/evaluation/{experiment_id}/unmatched_gt_optional_{execution_id}.csv")
    df_matched_events.to_csv(f"/mnt/data/comparison/evaluation/{experiment_id}/matched_vmi_gt_{execution_id}.csv")
    df_unmatched_vmi_events.to_csv(f"/mnt/data/comparison/evaluation/{experiment_id}/unmatched_vmi_{execution_id}.csv")
    vmi_invm_diff.to_csv(f"/mnt/data/comparison/evaluation/{experiment_id}/vmi_invm_diff{execution_id}.csv")
    df_mandatory_match.to_csv(f"/mnt/data/comparison/evaluation/{experiment_id}/mandatory_match_{execution_id}.csv")
    with open(f"/mnt/data/comparison/evaluation/{experiment_id}/ghost_events_{execution_id}.txt", "w") as t:
        t.write("\n".join([str(x) for x in ghost_events]))
    # with open(f"/mnt/data/comparison/evaluation/{experiment_id}/matched_invm_gt_{execution_id}.csv", 'wb') as f:
    #     df_matched_events.to_csv(f)

    return {
        "mandatory_events_count": len(gt_mandatory.index),
        "optional_events_count": len(gt_optional.index),
        "matched_events_count": len(df_matched_events.index),
        "unmatched_gt_mandatory_count": len(df_unmatched_gt_mandatory.index),
        "unmatched_gt_optional_count": len(df_unmatched_gt_optional.index),
        "recorded_invm": len(invm_events.index),
        "recorded_vmi": len(vmi_events.index),
        "ghost_events_count": len(ghost_events)
    }


if __name__ == "__main__":
    configure_logging()
    argparser = argparse.ArgumentParser(
        description="Compare EtwStim Ground Truth events with VMI events"
    )
    argparser.add_argument(
        "-e", "--etl", help="parsed ETL file of the execution"
    )
    argparser.add_argument(
        "-x", "--xed2", help="parsed XED2 file of the execution"
    )
    argparser.add_argument(
        "-g", "--ground-truth", help="EtwStim ground truth file"
    )
    argparser.add_argument(
        "-s", "--sandbox-experiment", help="sandbox experiment ID"
    )
    args = argparser.parse_args()
    executions_summary = {}
    if args.sandbox_experiment and uuid.UUID(args.sandbox_experiment):
        experiment_id = args.sandbox_experiment
        ids = fetch_successful_ids(args.sandbox_experiment)
        logger.debug(f"Starting evaluation for experiment {experiment_id} with {len(ids)} executions")

        for execution_id in ids:
            vmi_file_path = f'/mnt/data/comparison/xed2/xed_{execution_id}_compact.json'
            invm_file_path = f'/mnt/data/comparison/etl/etl_{execution_id}_compact.json'
            ground_truth_file_path = f'/mnt/data/comparison/etwstim/EtwStimEvents_{execution_id}_compact.json'
            executions_summary[execution_id] = analyse_execution(vmi_file_path, invm_file_path, ground_truth_file_path,
                                                                 execution_id, experiment_id)
        df_executions_summary = pd.DataFrame.from_dict(executions_summary, orient='index')
        df_executions_summary.to_csv(f"/mnt/data/comparison/evaluation/{experiment_id}/execution_summary.csv")

    elif os.path.exists(args.etl) and os.path.exists(args.xed2) and os.path.exists(args.ground_truth):
        execution_id = uuid.uuid4()
        experiment_id = uuid.uuid4()
        logger.debug(f"{execution_id=}, {experiment_id=} were generated as none was passed")
        executions_summary[execution_id] = analyse_execution(args.xed2, args.etl, args.ground_truth, execution_id,
                                                             experiment_id)
        df_executions_summary = pd.DataFrame.from_dict(executions_summary, orient='index')
        df_executions_summary.to_csv(f"/mnt/data/comparison/evaluation/{experiment_id}/execution_summary.csv")
