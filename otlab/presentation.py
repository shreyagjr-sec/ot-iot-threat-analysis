"""Deterministic display text for persisted policy findings; never changes verdicts."""


def explain(row):
    finding = row['finding']
    parts = [f"Source {row['source']} sent Modbus function {row['function']} to unit {row['unit']}."]
    if 'unapproved_source' in finding['reasons']:
        parts.append('The source is outside the approved source list.')
    for violation in finding['violations']:
        address, value = violation['address'], violation['value']
        if violation['reason'] == 'out_of_range':
            lower, upper = violation['allowed']
            parts.append(f'Register {address}: requested {value}; allowed range {lower} to {upper}.')
        else:
            parts.append(f'Writing {value} to register {address} is prohibited by this policy.')
    if finding['verdict'] == 'allowed_write':
        parts.append('No violation of the configured static write policy was found.')
    elif finding['verdict'] == 'not_a_write':
        parts.append('This read is outside the write-policy assessment.')
    elif finding['verdict'] == 'unassessed':
        parts.append('This transaction was not assessed by the configured policy.')
    parts.append(f"Observed response: {row['response_status']}.")
    parts.append('A protocol reply does not prove physical actuation or source identity.')
    return ' '.join(parts)
