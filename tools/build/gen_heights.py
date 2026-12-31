#!/usr/bin/env python3
"""Makes src/monero/heights_table.h: points of the Monero main chain.

    python tools/build/gen_heights.py https://node.example:18081

Run it before a release: the newest block in the table is what a new wallet
starts from when the device knows nothing newer. Only public numbers are
asked for (block times, blocks of round output numbers).
Needs Python 3.8+, nothing else. An interrupted run goes on where it stopped
(heights_cache.json in the current folder).
"""
import json, os, sys, time, urllib.request

TIME_STEP, OUT_STEP = 7500, 50000
CACHE = 'heights_cache.json'


def call(node, path, body):
    for k in range(40):
        try:
            r = urllib.request.Request(node + path, json.dumps(body).encode(), {'Content-Type': 'application/json'})
            return json.load(urllib.request.urlopen(r, timeout=30))
        except Exception as e:
            print('retry:', e, file=sys.stderr)
            time.sleep(min(20, 2 + k))
    sys.exit('the node does not answer')


def rpc(node, method, params):
    j = call(node, '/json_rpc', {'jsonrpc': '2.0', 'id': '0', 'method': method, 'params': params})
    if 'result' not in j: sys.exit('%s: %s' % (method, j.get('error')))
    return j['result']


def write(times, outs, top, top_time, path):
    assert all(a < b for a, b in zip(times, times[1:] + [top_time])), 'block times go back'
    assert all(a <= b for a, b in zip(outs, outs[1:] + [top])), 'output blocks go back'
    assert (len(times) - 1) * TIME_STEP < top <= len(times) * TIME_STEP + 60
    def rows(v): return '\n'.join('    ' + ' '.join('%du,' % x for x in v[i:i + 8]) for i in range(0, len(v), 8))
    with open(path, 'w', newline='\n') as f:
        f.write('''// Made by tools/build/gen_heights.py - do not edit.
// Monero main chain up to block %d.
#include <stdint.h>
#define MW_HT_TOP_HEIGHT %du
#define MW_HT_TOP_TIME   %du
#define MW_HT_TIME_STEP  %du
#define MW_HT_OUT_STEP   %du
// Time of block i * MW_HT_TIME_STEP.
static const uint32_t k_time[] = {
%s
};
// Block of the RingCT output number i * MW_HT_OUT_STEP.
static const uint32_t k_out[] = {
%s
};
''' % (top, top, top_time, TIME_STEP, OUT_STEP, rows(times), rows(outs)))


def main():
    if len(sys.argv) != 2: sys.exit(__doc__)
    node = sys.argv[1].rstrip('/')
    c = json.load(open(CACHE)) if os.path.exists(CACHE) else {'t': {}, 'o': {}}
    info = rpc(node, 'get_info', {})
    if not info.get('mainnet', True): sys.exit('not a main network node')
    # An hour back: no reorganisation reaches it.
    top = info['height'] - 30
    def when(h):
        if str(h) not in c['t']:
            c['t'][str(h)] = rpc(node, 'get_block_header_by_height', {'height': h})['block_header']['timestamp']
            json.dump(c, open(CACHE, 'w'))
        return c['t'][str(h)]
    # The first block has no time (0): the one after it.
    times = [when(max(h, 1)) for h in range(0, top, TIME_STEP)]
    i, n = 0, 50
    while True:
        if str(i) in c['o']: i += 1; continue
        j = call(node, '/get_outs', {'outputs': [{'amount': 0, 'index': (i + k) * OUT_STEP} for k in range(n)], 'get_txid': False})
        if j.get('outs'):
            for k, o in enumerate(j['outs']): c['o'][str(i + k)] = o['height']
            json.dump(c, open(CACHE, 'w'))
        elif n > 1: n = max(1, n // 2)      # past the newest output, or too many at once
        else: break
    outs = [h for h in (c['o'][str(k)] for k in range(i)) if h <= top]
    here = os.path.dirname(os.path.abspath(__file__))
    write(times, outs, top, when(top), os.path.join(here, '..', '..', 'src', 'monero', 'heights_table.h'))
    print('block %d, %d times, %d outputs' % (top, len(times), len(outs)))


if __name__ == '__main__':
    main()
