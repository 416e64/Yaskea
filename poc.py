#!/usr/bin/env python3
#
# Copyright 2026 & (And) <416e64@tuta.io>
#
#   Licensed under the Apache License, Version 2.0 (the "License");
#   you may not use this file except in compliance with the License.
#   You may obtain a copy of the License at
#
#       http://www.apache.org/licenses/LICENSE-2.0
#
#   Unless required by applicable law or agreed to in writing, software
#   distributed under the License is distributed on an "AS IS" BASIS,
#   WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
#   See the License for the specific language governing permissions and
#   limitations under the License.


from os import urandom
from secrets import SystemRandom
from time import perf_counter
from typing import Callable
from collections import Counter

FULL = 256
HALF = FULL // 2
verbose = True


def stream(mb: float | int = 1, data: bytes | None = None) -> tuple:
    if data is None:
        data = urandom(int(mb * pow(FULL * 4, 2)))

    _size = len(data)

    if verbose:
        print(f"Data size: {_size}b")

    return data, _size


def secret(rounds: int = 1, _key: bytes | None = None) -> tuple:
    """It generates a key of N blocks (each block is 128 bytes of either 0-127 or
    128-255) if a _key is not provided.
    It calculates the associated magic number."""

    if _key is None:
        source = (range(0, HALF), range(HALF, FULL))
        _key = list()

        for _ in range(rounds):
            subkey = list(source[SystemRandom().randint(0, 1)])

            SystemRandom().shuffle(subkey)

            _key += subkey

        _key = bytes(_key)

    else:
        rounds = len(_key) // HALF

    _length = HALF * rounds
    _forward = tuple(enumerate(tuple(n * HALF for n in range(rounds)), 2))
    _reverse = tuple(
        reversed(_forward),
    )  # precomputed tables used for loop optimization
    _magic = 0
    i = _length
    j = 1

    for n, byte in enumerate(_key):
        _magic += i * (byte + 1)
        i = (i + (((n * 2) + 1) * j)) % _length
        j *= -1

    if verbose:
        print(f"Key size: {_length}b - {_length // (HALF // 2)} rounds/b")

    return _key, _length, _magic, _forward, _reverse


def substitution(
    value: int,
    _key: bytearray,
    i: int,
    j: int,
    _full: int,
    _half: int,
) -> int:
    """Byte substitution based on the subkey indexes/values as a reversible bipartite
    lookup table"""

    if _key[i] < _half:  # check if the subkey is lower or upper range
        return (_key.index(value, i, j) - i + _half) if value < _half else _key[
            i + value - _half
        ]
    else:
        return _key[i + value] if value < _half else _key.index(value, i, j) - i


def rotation(
    yt: int,
    zt: int,
    y: int,
    z: int,
    bt: int,
    q: int,
    ic: int,
    _key: bytearray,
    k1: int,
    k2: int,
    subkey: bytearray,
    _half: int,
    _full: int,
) -> bytearray:
    """Mutates the current key block for the next byte cycle. It uses the subkey
    buffer to reduce allocations."""

    # indexes for rotation and swap
    k3 = ((yt := substitution(yt, _key, k1, k2, _full, _half)) + z) % _half
    k4 = ((zt := substitution(zt, _key, k1, k2, _full, _half)) + y) % _half

    if k3 == k4:
        k4 = _half - k3 - 1

    k1t, k2t = (k3, k4) if k3 < k4 else (k4, k3)  # ordered indexes
    subkey[:] = _key[k1: k2]

    if (k3 ^ k4) % 2 == 0:
        subkey[:] = subkey[::-1]

    if (y ^ z) % 2 == 0:
        # subkey rotation
        k3t = k3 if (bt ^ q) % 2 == 0 else -k3
        subkey[:] = subkey[k3t:] + subkey[: k3t]

        # segment of subkey[k3: k4]
        if ic % 2 == 0:
            subkey[k1t: k2t] = subkey[k1t: k2t][::-1]

        if (yt ^ zt) % 2 == 0:
            subkey[:] = subkey[: k1t] + subkey[k2t:] + subkey[k1t: k2t]
        else:
            subkey[:] = subkey[k1t: k2t] + subkey[: k1t] + subkey[k2t:]
    else:  # complementary process using k4 index
        k4t = -k4 if (bt ^ q) % 2 == 0 else k4
        subkey[:] = subkey[k4t:] + subkey[: k4t]

        if ic % 2 != 0:
            subkey[k1t: k2t] = subkey[k1t: k2t][::-1]

        if (yt ^ zt) % 2 == 0:
            subkey[:] = subkey[k1t: k2t] + subkey[: k1t] + subkey[k2t:]
        else:
            subkey[:] = subkey[: k1t] + subkey[k2t:] + subkey[k1t: k2t]

    subkey[k3], subkey[k4] = subkey[k4], subkey[k3]  # indexes swap
    _key[k1: k2] = subkey  # subkey save before overwrite (below reads from _key)

    # inverse permutation with range flip (0-127 ↔ 128-255)
    if _key[k1] < _half:
        for k in range(_half):
            subkey[_key[k1 + k]] = _half + k
    else:
        for k in range(_half):
            subkey[_key[k1 + k] - _half] = k

    return subkey  # final subkey for next byte


def encrypt(
    data: bytearray, _size: int, _key: bytearray,
    _length: int, _magic: int, _forward: tuple,
) -> None:
    # initial state
    _full = FULL
    _half = HALF
    i = k1 = 0
    k2 = k1 + _half
    ct = c = (_magic + _size) % _length
    x = (_magic + c) % _full
    q = (x + 2) * (c + 3)
    mt = _magic = _magic - q
    r = True
    s = bytearray(_half)

    for n, byte in enumerate(data):
        p = _magic + (x := substitution(x, _key, k1, k2, _full, _half))
        a = b = byte

        # byte processing
        for t, j in _forward:
            byte = (byte + p + t) % _full
            b += (byte := substitution(byte, _key, j, j + _half, _full, _half))

        bt = data[n] = (byte + p + 1) % _full  # cipher byte
        z = b + q
        zt = z % _full
        ic = i ^ c
        ac = a ^ c

        if (_magic := _magic - zt - 1) < _full:
            mt = _magic = mt + _magic + 1

        if (c := c - 1) < 0:
            ct = c = ct + ((_magic + _size) % _length) + 1

        y = _magic + c
        yt = y % _full
        x = (x + yt) % _full

        if r and (ac % 2 == 0):
            r = False
            _key[k1: k2] = rotation(
                yt,
                zt,
                y,
                z,
                bt,
                q,
                ic,
                _key,
                k1,
                k2,
                s,
                _half,
                _full,
            )

        q = (x + 2) * (c + 3)

        if (i := (i + 1) % _half) == 0:
            k1 = k2 % _length
            k2 = k1 + _half
            r = True


def decrypt(
    data: bytearray, _size: int, _key: bytearray,
    _length: int, _magic: int, _reverse: tuple,
) -> None:
    # initial state
    _full = FULL
    _half = HALF
    i = k1 = 0
    k2 = k1 + _half
    ct = c = (_magic + _size) % _length
    x = (_magic + c) % _full
    q = (x + 2) * (c + 3)
    mt = _magic = _magic - q
    r = True
    s = bytearray(_half)

    for n, byte in enumerate(data):
        p = _magic + (x := substitution(x, _key, k1, k2, _full, _half))
        bt = byte
        b = byte = (byte - p - 1) % _full

        # byte processing
        for t, j in _reverse:
            byte = (
                (substitution(byte, _key, j, j + _half, _full, _half) - p - t) % _full
            )
            b += byte

        a = data[n] = byte  # plain byte
        z = b + q
        zt = z % _full
        ic = i ^ c
        ac = a ^ c

        if (_magic := _magic - zt - 1) < _full:
            mt = _magic = mt + _magic + 1

        if (c := c - 1) < 0:
            ct = c = ct + ((_magic + _size) % _length) + 1

        y = _magic + c
        yt = y % _full
        x = (x + yt) % _full

        if r and (ac % 2 == 0):
            r = False
            _key[k1: k2] = rotation(
                yt,
                zt,
                y,
                z,
                bt,
                q,
                ic,
                _key,
                k1,
                k2,
                s,
                _half,
                _full,
            )

        q = (x + 2) * (c + 3)

        if (i := (i + 1) % _half) == 0:
            k1 = k2 % _length
            k2 = k1 + _half
            r = True


def run(
    fun: Callable, _input: bytes, _size: int, _key: bytes,
    _length: int, _magic: int, table: tuple,
) -> bytes:
    """Run the cipher flow (encryption/decryption forward and reversed pass) and
    prints the execution time"""

    output = bytearray(_input)
    _ = perf_counter()

    fun(output, _size, bytearray(_key), _length, _magic, table)
    output[:] = output[::-1]  # data stream inverse
    fun(output, _size, bytearray(_key), _length, _magic, table)

    if verbose:
        print(f"Took {round((perf_counter() - _), 2)}s")

    return bytes(output)


def frequency(plain: bytes, cipher: bytes, _size: int, _hex: bool = False) -> None:
    """Counts and prints byte frequency distribution for plain and cipher stream."""

    if _hex:
        f1 = Counter(b.to_bytes().hex() for b in plain[:_size])
        f2 = Counter(b.to_bytes().hex() for b in cipher[:_size])
    else:
        f1 = Counter(plain[:_size])
        f2 = Counter(cipher[:_size])

    if verbose:
        print(
            f"Plain frequency:  {sorted(f1.items())}\nCipher frequency: "
            f"{sorted(f2.items())}".replace(
                "'",
                "",
            ),
        )


if __name__ == "__main__":
    print("Generating stream...")

    unencrypted, size = stream(mb=1)
    key, length, magic, forward, reverse = secret(rounds=2)

    print("\nEncrypting...")

    encrypted = run(encrypt, unencrypted, size, key, length, magic, forward)

    print("\nDecrypting...")

    decrypted = run(decrypt, encrypted, size, key, length, magic, reverse)

    assert unencrypted == decrypted

    print("\nGenerating results...")

    frequency(unencrypted, encrypted, size, _hex=False)
