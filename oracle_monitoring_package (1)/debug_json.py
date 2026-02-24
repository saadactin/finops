import json
with open('agent_detail.json', 'r') as f:
    data = json.load(f)

def print_structure(d, indent=0):
    if isinstance(d, dict):
        for k, v in d.items():
            print('  ' * indent + str(k) + ': ' + str(type(v)))
            if isinstance(v, (dict, list)) and indent < 2:
                print_structure(v, indent + 1)
    elif isinstance(d, list):
        print('  ' * indent + 'List of ' + str(len(d)) + ' items')
        if len(d) > 0 and indent < 2:
            print_structure(d[0], indent + 1)

print_structure(data)
