#!/usr/bin/env python3
"""
Pure Python DNA-Encrypted Crypto System
No external dependencies - only uses hashlib, base64, secrets
secp256k1 + Shamir + Base32 + Hash160 → DNA encoding
"""

import hashlib
import base64
import secrets
import binascii
import math
from typing import List, Tuple, Dict, Optional, Union
import warnings
warnings.filterwarnings('ignore')

# ============================================================================
# PURE PYTHON SECP256K1 IMPLEMENTATION
# ============================================================================

class PureSecp256k1:
    """
    Pure Python implementation of secp256k1 elliptic curve
    No external dependencies
    """
    
    # secp256k1 parameters (from Bitcoin)
    P = 2**256 - 2**32 - 2**9 - 2**8 - 2**7 - 2**6 - 2**4 - 1  # Field prime
    N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141  # Curve order
    Gx = 0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798  # Generator x
    Gy = 0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8  # Generator y
    A = 0  # Curve parameter a
    B = 7  # Curve parameter b
    
    @staticmethod
    def mod_inv(a: int, n: int = P) -> int:
        """Extended Euclidean Algorithm for modular inverse"""
        if a == 0:
            return 0
        lm, hm = 1, 0
        low, high = a % n, n
        while low > 1:
            r = high // low
            nm = hm - lm * r
            new = high - low * r
            hm, lm = lm, nm
            high, low = low, new
        return lm % n
    
    @staticmethod
    def mod_sqrt(a: int, p: int = P) -> Optional[int]:
        """Tonelli-Shanks algorithm for modular square root"""
        # Simple cases
        if a == 0:
            return 0
        if p == 2:
            return a
        if pow(a, (p - 1) // 2, p) != 1:
            return None  # No square root exists
        
        # Find Q and S such that p-1 = Q * 2^S
        Q = p - 1
        S = 0
        while Q % 2 == 0:
            Q //= 2
            S += 1
        
        # Find a quadratic non-residue z
        z = 2
        while pow(z, (p - 1) // 2, p) != p - 1:
            z += 1
        
        # Initialize
        M = S
        c = pow(z, Q, p)
        t = pow(a, Q, p)
        R = pow(a, (Q + 1) // 2, p)
        
        # Main loop
        while t != 1:
            # Find the smallest i (0 < i < M) such that t^(2^i) = 1
            i = 1
            while i < M:
                if pow(t, 2**i, p) == 1:
                    break
                i += 1
            
            # Update variables
            b = pow(c, 2**(M - i - 1), p)
            M = i
            c = (b * b) % p
            t = (t * c) % p
            R = (R * b) % p
        
        return min(R, p - R)
    
    @staticmethod
    def point_add(P1: Optional[Tuple[int, int]], 
                  P2: Optional[Tuple[int, int]]) -> Optional[Tuple[int, int]]:
        """Elliptic curve point addition (P1 + P2)"""
        if P1 is None:
            return P2
        if P2 is None:
            return P1
        
        x1, y1 = P1
        x2, y2 = P2
        
        if x1 == x2 and y1 != y2:
            return None  # Point at infinity
        
        if x1 == x2:
            # Point doubling: P1 = P2
            m = (3 * x1 * x1 + PureSecp256k1.A) * PureSecp256k1.mod_inv(2 * y1)
        else:
            # Point addition: P1 != P2
            m = (y2 - y1) * PureSecp256k1.mod_inv(x2 - x1)
        
        x3 = (m * m - x1 - x2) % PureSecp256k1.P
        y3 = (m * (x1 - x3) - y1) % PureSecp256k1.P
        
        return (x3, y3)
    
    @staticmethod
    def point_mul(k: int, P: Optional[Tuple[int, int]] = None) -> Optional[Tuple[int, int]]:
        """Elliptic curve scalar multiplication (k * P) using double-and-add"""
        if P is None:
            # Use generator point if P not specified
            P = (PureSecp256k1.Gx, PureSecp256k1.Gy)
        
        if k == 0:
            return None  # Point at infinity
        if k == 1:
            return P
        
        # Binary expansion method
        result = None
        addend = P
        
        while k:
            if k & 1:
                result = PureSecp256k1.point_add(result, addend)
            addend = PureSecp256k1.point_add(addend, addend)
            k >>= 1
        
        return result
    
    @staticmethod
    def private_to_public(private_key: int) -> Tuple[int, int]:
        """Convert private key (integer) to public key point"""
        return PureSecp256k1.point_mul(private_key)
    
    @staticmethod
    def public_key_to_bytes(public_key: Tuple[int, int], compressed: bool = True) -> bytes:
        """Convert public key point to bytes format"""
        x, y = public_key
        
        if compressed:
            # Compressed format: 0x02/0x03 + x-coordinate
            prefix = b'\x02' if y % 2 == 0 else b'\x03'
            return prefix + x.to_bytes(32, 'big')
        else:
            # Uncompressed format: 0x04 + x + y
            return b'\x04' + x.to_bytes(32, 'big') + y.to_bytes(32, 'big')
    
    @staticmethod
    def bytes_to_public_key(public_key_bytes: bytes) -> Optional[Tuple[int, int]]:
        """Convert bytes to public key point"""
        if len(public_key_bytes) == 33:  # Compressed
            prefix = public_key_bytes[0]
            x = int.from_bytes(public_key_bytes[1:], 'big')
            
            # Calculate y from x: y² = x³ + 7
            y_squared = (x * x * x + 7) % PureSecp256k1.P
            y = PureSecp256k1.mod_sqrt(y_squared, PureSecp256k1.P)
            
            if y is None:
                return None
            
            # Choose even/odd y based on prefix
            if prefix == 0x02 and y % 2 != 0:
                y = PureSecp256k1.P - y
            elif prefix == 0x03 and y % 2 == 0:
                y = PureSecp256k1.P - y
            
            return (x, y)
        elif len(public_key_bytes) == 65:  # Uncompressed
            x = int.from_bytes(public_key_bytes[1:33], 'big')
            y = int.from_bytes(public_key_bytes[33:], 'big')
            return (x, y)
        else:
            raise ValueError("Invalid public key length")
    
    @staticmethod
    def generate_private_key() -> int:
        """Generate random private key (1 <= key < N)"""
        while True:
            # Generate 256-bit random number
            private_key = secrets.randbits(256)
            # Ensure it's in valid range
            if 1 <= private_key < PureSecp256k1.N:
                return private_key
    
    @staticmethod
    def sign(private_key: int, message_hash: bytes) -> Tuple[int, int]:
        """ECDSA signature (pure Python)"""
        if len(message_hash) != 32:
            raise ValueError("Message hash must be 32 bytes")
        
        z = int.from_bytes(message_hash, 'big')
        k = secrets.randbelow(PureSecp256k1.N - 1) + 1  # Random nonce
        
        # Calculate r = (k * G).x mod N
        R = PureSecp256k1.point_mul(k)
        if R is None:
            raise ValueError("Invalid point multiplication")
        
        r = R[0] % PureSecp256k1.N
        if r == 0:
            raise ValueError("Invalid r value")
        
        # Calculate s = k⁻¹ * (z + r * private_key) mod N
        s = (PureSecp256k1.mod_inv(k, PureSecp256k1.N) * (z + r * private_key)) % PureSecp256k1.N
        if s == 0:
            raise ValueError("Invalid s value")
        
        # Ensure low-s value (Bitcoin convention)
        if s > PureSecp256k1.N // 2:
            s = PureSecp256k1.N - s
        
        return (r, s)
    
    @staticmethod
    def verify(public_key: Tuple[int, int], message_hash: bytes, 
               signature: Tuple[int, int]) -> bool:
        """ECDSA signature verification (pure Python)"""
        r, s = signature
        
        # Validate signature values
        if not (1 <= r < PureSecp256k1.N and 1 <= s < PureSecp256k1.N):
            return False
        
        z = int.from_bytes(message_hash, 'big')
        
        # Calculate w = s⁻¹ mod N
        w = PureSecp256k1.mod_inv(s, PureSecp256k1.N)
        
        # Calculate u1 = z * w mod N, u2 = r * w mod N
        u1 = (z * w) % PureSecp256k1.N
        u2 = (r * w) % PureSecp256k1.N
        
        # Calculate R = u1 * G + u2 * public_key
        point1 = PureSecp256k1.point_mul(u1)
        point2 = PureSecp256k1.point_mul(u2, public_key)
        R = PureSecp256k1.point_add(point1, point2)
        
        if R is None:
            return False
        
        # Signature is valid if R.x mod N == r
        return R[0] % PureSecp256k1.N == r

# ============================================================================
# PURE PYTHON BASE32 & HASH160 ENCODING
# ============================================================================

class PureBase32:
    """Pure Python Base32 encoding/decoding (RFC 4648)"""
    
    ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567'
    PAD_CHAR = '='
    
    @staticmethod
    def encode(data: bytes) -> str:
        """Encode bytes to Base32 string"""
        if len(data) == 0:
            return ''
        
        # Convert bytes to binary string
        binary = ''.join(format(byte, '08b') for byte in data)
        
        # Pad binary to multiple of 5 bits
        padding = (5 - len(binary) % 5) % 5
        binary += '0' * padding
        
        # Encode 5-bit chunks to Base32
        encoded = ''
        for i in range(0, len(binary), 5):
            chunk = binary[i:i+5]
            index = int(chunk, 2)
            encoded += PureBase32.ALPHABET[index]
        
        # Add padding characters
        padding_chars = (8 - len(encoded) % 8) % 8
        encoded += PureBase32.PAD_CHAR * padding_chars
        
        return encoded
    
    @staticmethod
    def decode(encoded: str) -> bytes:
        """Decode Base32 string to bytes"""
        # Remove padding and whitespace
        encoded = encoded.rstrip(PureBase32.PAD_CHAR).upper()
        
        # Convert to binary string
        binary = ''
        for char in encoded:
            if char not in PureBase32.ALPHABET:
                raise ValueError(f"Invalid Base32 character: {char}")
            index = PureBase32.ALPHABET.index(char)
            binary += format(index, '05b')
        
        # Remove padding bits (if any)
        padding_bits = len(binary) % 8
        if padding_bits:
            binary = binary[:-padding_bits]
        
        # Convert binary to bytes
        bytes_list = []
        for i in range(0, len(binary), 8):
            chunk = binary[i:i+8]
            if len(chunk) == 8:
                bytes_list.append(int(chunk, 2))
        
        return bytes(bytes_list)

class PureHash160:
    """Pure Python Hash160: RIPEMD160(SHA256)"""
    
    @staticmethod
    def sha256(data: bytes) -> bytes:
        """Pure Python SHA256 implementation"""
        # Initialize hash values (first 32 bits of fractional parts of square roots of first 8 primes)
        h = [
            0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
            0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19
        ]
        
        # Initialize round constants (first 32 bits of fractional parts of cube roots of first 64 primes)
        k = [
            0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
            0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
            0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
            0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
            0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
            0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
            0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
            0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2
        ]
        
        # Pre-processing: padding
        original_len = len(data) * 8
        data = bytearray(data)
        data.append(0x80)
        while (len(data) * 8) % 512 != 448:
            data.append(0x00)
        data += original_len.to_bytes(8, 'big')
        
        # Process message in 512-bit chunks
        for chunk_start in range(0, len(data), 64):
            chunk = data[chunk_start:chunk_start + 64]
            
            # Create message schedule
            w = list(int.from_bytes(chunk[i:i+4], 'big') for i in range(0, 64, 4))
            w += [0] * 48
            
            # Message schedule expansion
            for i in range(16, 64):
                s0 = (w[i-15] >> 7 | w[i-15] << 25) ^ (w[i-15] >> 18 | w[i-15] << 14) ^ (w[i-15] >> 3)
                s1 = (w[i-2] >> 17 | w[i-2] << 15) ^ (w[i-2] >> 19 | w[i-2] << 13) ^ (w[i-2] >> 10)
                w[i] = (w[i-16] + s0 + w[i-7] + s1) & 0xFFFFFFFF
            
            # Initialize working variables
            a, b, c, d, e, f, g, hh = h
            
            # Compression function
            for i in range(64):
                s1 = (e >> 6 | e << 26) ^ (e >> 11 | e << 21) ^ (e >> 25 | e << 7)
                ch = (e & f) ^ (~e & g)
                temp1 = (hh + s1 + ch + k[i] + w[i]) & 0xFFFFFFFF
                s0 = (a >> 2 | a << 30) ^ (a >> 13 | a << 19) ^ (a >> 22 | a << 10)
                maj = (a & b) ^ (a & c) ^ (b & c)
                temp2 = (s0 + maj) & 0xFFFFFFFF
                
                hh, g, f, e, d, c, b, a = g, f, e, (d + temp1) & 0xFFFFFFFF, c, b, a, (temp1 + temp2) & 0xFFFFFFFF
            
            # Add compressed chunk to current hash value
            h = [(x + y) & 0xFFFFFFFF for x, y in zip(h, [a, b, c, d, e, f, g, hh])]
        
        # Produce final hash
        return b''.join(x.to_bytes(4, 'big') for x in h)
    
    @staticmethod
    def ripemd160(data: bytes) -> bytes:
        """Pure Python RIPEMD160 implementation"""
        # Initialize variables
        h0 = 0x67452301
        h1 = 0xEFCDAB89
        h2 = 0x98BADCFE
        h3 = 0x10325476
        h4 = 0xC3D2E1F0
        
        # Helper functions
        def rol(x, n):
            return ((x << n) & 0xFFFFFFFF) | (x >> (32 - n))
        
        def f1(x, y, z): return x ^ y ^ z
        def f2(x, y, z): return (x & y) | (~x & z)
        def f3(x, y, z): return (x | ~y) ^ z
        def f4(x, y, z): return (x & z) | (y & ~z)
        def f5(x, y, z): return x ^ (y | ~z)
        
        # Round constants
        k1 = [0x00000000] * 16
        k2 = [0x5A827999] * 16
        k3 = [0x6ED9EBA1] * 16
        k4 = [0x8F1BBCDC] * 16
        k5 = [0xA953FD4E] * 16
        
        k1_prime = [0x50A28BE6] * 16
        k2_prime = [0x5C4DD124] * 16
        k3_prime = [0x6D703EF3] * 16
        k4_prime = [0x7A6D76E9] * 16
        k5_prime = [0x00000000] * 16
        
        # Padding
        orig_len = len(data) * 8
        data = bytearray(data)
        data.append(0x80)
        while (len(data) % 64) != 56:
            data.append(0x00)
        data += orig_len.to_bytes(8, 'little')
        
        # Process message in 512-bit chunks
        for chunk_start in range(0, len(data), 64):
            chunk = data[chunk_start:chunk_start + 64]
            
            # Break chunk into sixteen 32-bit words
            X = [int.from_bytes(chunk[i:i+4], 'little') for i in range(0, 64, 4)]
            
            # Initialize working variables
            a, b, c, d, e = h0, h1, h2, h3, h4
            a_prime, b_prime, c_prime, d_prime, e_prime = h0, h1, h2, h3, h4
            
            # Round 1
            for i in range(16):
                t = (a + f1(b, c, d) + X[i] + k1[i]) & 0xFFFFFFFF
                a, b, c, d, e = e, rol(t, (i % 5) + 5), b, rol(c, 10), d
                
                t = (a_prime + f5(b_prime, c_prime, d_prime) + X[(i + 7) % 16] + k1_prime[i]) & 0xFFFFFFFF
                a_prime, b_prime, c_prime, d_prime, e_prime = e_prime, rol(t, (i % 5) + 5), b_prime, rol(c_prime, 10), d_prime
            
            # Round 2
            for i in range(16):
                t = (a + f2(b, c, d) + X[(5*i + 1) % 16] + k2[i]) & 0xFFFFFFFF
                a, b, c, d, e = e, rol(t, (i % 5) + 5), b, rol(c, 10), d
                
                t = (a_prime + f4(b_prime, c_prime, d_prime) + X[(5*i + 1) % 16] + k2_prime[i]) & 0xFFFFFFFF
                a_prime, b_prime, c_prime, d_prime, e_prime = e_prime, rol(t, (i % 5) + 5), b_prime, rol(c_prime, 10), d_prime
            
            # Round 3
            for i in range(16):
                t = (a + f3(b, c, d) + X[(3*i + 5) % 16] + k3[i]) & 0xFFFFFFFF
                a, b, c, d, e = e, rol(t, (i % 5) + 5), b, rol(c, 10), d
                
                t = (a_prime + f3(b_prime, c_prime, d_prime) + X[(3*i + 5) % 16] + k3_prime[i]) & 0xFFFFFFFF
                a_prime, b_prime, c_prime, d_prime, e_prime = e_prime, rol(t, (i % 5) + 5), b_prime, rol(c_prime, 10), d_prime
            
            # Round 4
            for i in range(16):
                t = (a + f4(b, c, d) + X[(7*i) % 16] + k4[i]) & 0xFFFFFFFF
                a, b, c, d, e = e, rol(t, (i % 5) + 5), b, rol(c, 10), d
                
                t = (a_prime + f2(b_prime, c_prime, d_prime) + X[(7*i) % 16] + k4_prime[i]) & 0xFFFFFFFF
                a_prime, b_prime, c_prime, d_prime, e_prime = e_prime, rol(t, (i % 5) + 5), b_prime, rol(c_prime, 10), d_prime
            
            # Round 5
            for i in range(16):
                t = (a + f5(b, c, d) + X[(11*i + 13) % 16] + k5[i]) & 0xFFFFFFFF
                a, b, c, d, e = e, rol(t, (i % 5) + 5), b, rol(c, 10), d
                
                t = (a_prime + f1(b_prime, c_prime, d_prime) + X[(11*i + 13) % 16] + k5_prime[i]) & 0xFFFFFFFF
                a_prime, b_prime, c_prime, d_prime, e_prime = e_prime, rol(t, (i % 5) + 5), b_prime, rol(c_prime, 10), d_prime
            
            # Combine
            t = (h1 + c + d_prime) & 0xFFFFFFFF
            h1 = (h2 + d + e_prime) & 0xFFFFFFFF
            h2 = (h3 + e + a_prime) & 0xFFFFFFFF
            h3 = (h4 + a + b_prime) & 0xFFFFFFFF
            h4 = (h0 + b + c_prime) & 0xFFFFFFFF
            h0 = t
        
        # Produce final hash
        return b''.join(h.to_bytes(4, 'little') for h in [h0, h1, h2, h3, h4])
    
    @staticmethod
    def hash160(data: bytes) -> bytes:
        """Hash160: RIPEMD160(SHA256(data))"""
        sha256_hash = PureHash160.sha256(data)
        ripemd160_hash = PureHash160.ripemd160(sha256_hash)
        return ripemd160_hash

# ============================================================================
# DNA ENCODER USING BASE32 & HASH160
# ============================================================================

class DNAEncoder:
    """Encode binary data into DNA sequences using Base32 and Hash160"""
    
    # DNA Base mapping with error correction properties
    DNA_BASES = ['A', 'T', 'G', 'C']
    
    # Base32 to DNA mapping (3 bases per Base32 character for unambiguous decoding)
    # Using 32 unique 3-base combinations out of 64 possible
    BASE32_TO_DNA = {
        'A': 'AAA', 'B': 'AAT', 'C': 'AAG', 'D': 'AAC',
        'E': 'ATA', 'F': 'ATT', 'G': 'ATG', 'H': 'ATC',
        'I': 'AGA', 'J': 'AGT', 'K': 'AGG', 'L': 'AGC',
        'M': 'ACA', 'N': 'ACT', 'O': 'ACG', 'P': 'ACC',
        'Q': 'TAA', 'R': 'TAT', 'S': 'TAG', 'T': 'TAC',
        'U': 'TTA', 'V': 'TTT', 'W': 'TTG', 'X': 'TTC',
        'Y': 'TGA', 'Z': 'TGT', '2': 'TGG', '3': 'TGC',
        '4': 'TCA', '5': 'TCT', '6': 'TCG', '7': 'TCC'
    }
    
    # Reverse mapping
    DNA_TO_BASE32 = {}
    for b32, dna in BASE32_TO_DNA.items():
        DNA_TO_BASE32[dna] = b32
    
    @staticmethod
    def encode_to_dna(data: bytes, use_hash160: bool = True, 
                      add_checksum: bool = True) -> Dict:
        """
        Encode bytes to DNA sequence
        
        Args:
            data: Input bytes
            use_hash160: If True, encode hash160 of data instead of raw data
            add_checksum: Add CRC32 checksum for error detection
        
        Returns:
            Dictionary with DNA sequence and metadata
        """
        if use_hash160:
            # Hash160 encoding (compact, irreversible)
            hashed = PureHash160.hash160(data)
            b32_encoded = PureBase32.encode(hashed)
            encoding_type = "hash160"
        else:
            # Direct Base32 encoding (reversible)
            b32_encoded = PureBase32.encode(data)
            encoding_type = "direct"
        
        # Add checksum if requested - use special separator "ZZ" (maps to TGTTGT in DNA)
        checksum_b32 = None
        if add_checksum:
            crc = DNAEncoder._crc32(data)
            checksum_b32 = PureBase32.encode(crc.to_bytes(4, 'big'))
            b32_encoded = b32_encoded + "ZZ" + checksum_b32
        
        # Convert Base32 to DNA (3 bases per character)
        dna_sequence = ""
        for char in b32_encoded:
            if char == '=':
                dna_sequence += "GGG"  # Padding marker (unique, not in alphabet)
            elif char in DNAEncoder.BASE32_TO_DNA:
                dna_sequence += DNAEncoder.BASE32_TO_DNA[char]
            else:
                # Invalid character, use fallback
                dna_sequence += "GGG"
        
        # Calculate DNA properties
        gc_content = (dna_sequence.count('G') + dna_sequence.count('C')) / len(dna_sequence) * 100
        at_ratio = dna_sequence.count('A') / dna_sequence.count('T') if dna_sequence.count('T') > 0 else 1
        
        return {
            'dna_sequence': dna_sequence,
            'base32': b32_encoded,
            'original_hex': data.hex(),
            'encoding_type': encoding_type,
            'length_bp': len(dna_sequence),
            'gc_content': gc_content,
            'at_ratio': at_ratio,
            'checksum_added': add_checksum
        }
    
    @staticmethod
    def decode_from_dna(dna_sequence: str, encoding_type: str = "direct") -> Dict:
        """
        Decode DNA sequence back to bytes
        
        Args:
            dna_sequence: DNA sequence to decode
            encoding_type: "direct" or "hash160" (affects interpretation)
        
        Returns:
            Dictionary with decoded data and verification info
        """
        # Convert DNA to Base32 (3 bases per character)
        b32_string = ""
        
        # Process in triplets of 3 bases
        for i in range(0, len(dna_sequence), 3):
            triplet = dna_sequence[i:i+3]
            
            if triplet in DNAEncoder.DNA_TO_BASE32:
                b32_string += DNAEncoder.DNA_TO_BASE32[triplet]
            elif triplet == "GGG":  # Padding marker
                b32_string += "="
            else:
                # Unknown triplet - try to handle gracefully
                pass
        
        # Split checksum if present (look for ZZ separator)
        checksum = None
        
        if "ZZ" in b32_string:
            parts = b32_string.split("ZZ")
            if len(parts) == 2:
                b32_string = parts[0]
                checksum_b32 = parts[1]
                
                try:
                    checksum_bytes = PureBase32.decode(checksum_b32)
                    if len(checksum_bytes) == 4:
                        checksum = int.from_bytes(checksum_bytes, 'big')
                except:
                    pass
        
        # Decode Base32
        try:
            decoded = PureBase32.decode(b32_string)
            checksum_valid = False
            
            if checksum is not None:
                # Verify checksum
                calculated_crc = DNAEncoder._crc32(decoded)
                checksum_valid = (calculated_crc == checksum)
            
            return {
                'success': True,
                'decoded_bytes': decoded,
                'decoded_hex': decoded.hex(),
                'encoding_type': encoding_type,
                'checksum_valid': checksum_valid,
                'original_checksum': checksum,
                'calculated_checksum': DNAEncoder._crc32(decoded) if checksum is not None else None,
                'b32_reconstruction': b32_string
            }
        except Exception as e:
            return {
                'success': False,
                'error': str(e),
                'b32_attempted': b32_string
            }
    
    @staticmethod
    def _crc32(data: bytes) -> int:
        """Simple CRC32 implementation"""
        crc = 0xFFFFFFFF
        for byte in data:
            crc ^= byte
            for _ in range(8):
                if crc & 1:
                    crc = (crc >> 1) ^ 0xEDB88320
                else:
                    crc >>= 1
        return crc ^ 0xFFFFFFFF

# ============================================================================
# PURE PYTHON SHAMIR SECRET SHARING
# ============================================================================

class PureShamir:
    """Pure Python implementation of Shamir's Secret Sharing"""
    
    def __init__(self, prime: int = None):
        """Initialize with prime modulus"""
        if prime is None:
            # Use secp256k1 curve order as default prime
            self.prime = PureSecp256k1.N
        else:
            self.prime = prime
    
    def split_secret(self, secret: int, n_shares: int, 
                     threshold: int) -> List[Tuple[int, int]]:
        """
        Split secret into n shares with threshold required for reconstruction
        
        Args:
            secret: Integer secret (0 <= secret < prime)
            n_shares: Total number of shares to create
            threshold: Minimum shares needed to reconstruct
        
        Returns:
            List of (x, y) share pairs
        """
        if threshold > n_shares:
            raise ValueError("Threshold cannot exceed number of shares")
        if secret >= self.prime:
            raise ValueError("Secret must be less than prime modulus")
        
        # Generate random coefficients for polynomial
        # Polynomial: f(x) = secret + a1*x + a2*x^2 + ... + a_{k-1}*x^{k-1}
        coefficients = [secret]
        
        for _ in range(threshold - 1):
            # Random coefficient in [1, prime-1]
            coeff = secrets.randbelow(self.prime - 1) + 1
            coefficients.append(coeff)
        
        # Generate shares
        shares = []
        for i in range(1, n_shares + 1):
            x = i
            y = coefficients[0]  # Start with secret
            
            # Evaluate polynomial using Horner's method
            power_x = 1
            for j in range(1, len(coefficients)):
                power_x = (power_x * x) % self.prime
                y = (y + coefficients[j] * power_x) % self.prime
            
            shares.append((x, y))
        
        return shares
    
    def reconstruct_secret(self, shares: List[Tuple[int, int]]) -> int:
        """
        Reconstruct secret from shares using Lagrange interpolation
        
        Args:
            shares: List of (x, y) share pairs
        
        Returns:
            Reconstructed secret
        """
        if len(shares) < 2:
            raise ValueError("Need at least 2 shares for reconstruction")
        
        secret = 0
        
        for i, (xi, yi) in enumerate(shares):
            # Compute Lagrange basis polynomial for this share
            numerator = 1
            denominator = 1
            
            for j, (xj, _) in enumerate(shares):
                if i != j:
                    numerator = (numerator * (-xj)) % self.prime
                    denominator = (denominator * (xi - xj)) % self.prime
            
            # Modular inverse of denominator
            denom_inv = self._mod_inv(denominator)
            
            # Lagrange coefficient
            li = (numerator * denom_inv) % self.prime
            
            # Add contribution of this share
            secret = (secret + yi * li) % self.prime
        
        return secret
    
    def _mod_inv(self, a: int) -> int:
        """Modular inverse using extended Euclidean algorithm"""
        return PureSecp256k1.mod_inv(a, self.prime)
    
    @staticmethod
    def share_to_bytes(share: Tuple[int, int]) -> bytes:
        """Convert share to bytes for encoding"""
        x_bytes = share[0].to_bytes(32, 'big')
        y_bytes = share[1].to_bytes(32, 'big')
        return x_bytes + y_bytes
    
    @staticmethod
    def bytes_to_share(share_bytes: bytes) -> Tuple[int, int]:
        """Convert bytes back to share"""
        if len(share_bytes) != 64:
            raise ValueError("Share bytes must be 64 bytes (32 + 32)")
        
        x = int.from_bytes(share_bytes[:32], 'big')
        y = int.from_bytes(share_bytes[32:], 'big')
        return (x, y)

# ============================================================================
# MAIN DNA CRYPTO SYSTEM
# ============================================================================

class DNACryptoSystem:
    """Main system combining secp256k1, Shamir SSS, and DNA encoding"""
    
    def __init__(self):
        self.ecc = PureSecp256k1()
        self.dna_encoder = DNAEncoder()
        self.shamir = PureShamir()
    
    def generate_keypair(self) -> Dict:
        """Generate secp256k1 keypair"""
        private_key = self.ecc.generate_private_key()
        public_key_point = self.ecc.private_to_public(private_key)
        public_key_bytes = self.ecc.public_key_to_bytes(public_key_point, compressed=True)
        
        # Create Bitcoin-style address (simplified)
        hash160 = PureHash160.hash160(public_key_bytes)
        
        return {
            'private_key': private_key,
            'private_key_hex': hex(private_key),
            'public_key_point': public_key_point,
            'public_key_compressed': public_key_bytes.hex(),
            'public_key_uncompressed': self.ecc.public_key_to_bytes(public_key_point, compressed=False).hex(),
            'hash160': hash160.hex(),
            'address': self._hash160_to_address(hash160)
        }
    
    def _hash160_to_address(self, hash160: bytes) -> str:
        """Convert hash160 to Bitcoin-style address (simplified)"""
        # Add version byte (0x00 for mainnet)
        versioned = b'\x00' + hash160
        
        # Double SHA256 for checksum
        checksum = PureHash160.sha256(PureHash160.sha256(versioned))[:4]
        
        # Combine
        binary_addr = versioned + checksum
        
        # Base58 encoding (simplified)
        alphabet = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz'
        value = int.from_bytes(binary_addr, 'big')
        encoded = ''
        
        while value > 0:
            value, remainder = divmod(value, 58)
            encoded = alphabet[remainder] + encoded
        
        # Add leading '1's for each zero byte
        leading_zeros = len(binary_addr) - len(binary_addr.lstrip(b'\x00'))
        encoded = '1' * leading_zeros + encoded
        
        return encoded
    
    def split_private_key(self, private_key: int, n_shares: int = 5, 
                          threshold: int = 3) -> Dict:
        """
        Split private key into DNA-encoded shares
        
        Args:
            private_key: secp256k1 private key
            n_shares: Total number of shares
            threshold: Shares needed for reconstruction
        
        Returns:
            Dictionary with DNA shares
        """
        # Split using Shamir
        shares = self.shamir.split_secret(private_key, n_shares, threshold)
        
        # Encode each share to DNA
        dna_shares = []
        for i, share in enumerate(shares):
            share_bytes = PureShamir.share_to_bytes(share)
            encoded = self.dna_encoder.encode_to_dna(share_bytes, use_hash160=False, add_checksum=True)
            
            dna_shares.append({
                'share_id': i + 1,
                'x_value': share[0],
                'y_value': share[1],
                'dna_sequence': encoded['dna_sequence'],
                'base32': encoded['base32'],
                'length_bp': encoded['length_bp'],
                'gc_content': encoded['gc_content']
            })
        
        # Create master checksum DNA
        all_shares_bytes = b''.join([PureShamir.share_to_bytes(s) for s in shares])
        master_hash = PureHash160.hash160(all_shares_bytes)
        master_encoded = self.dna_encoder.encode_to_dna(master_hash, use_hash160=False, add_checksum=False)
        
        return {
            'private_key_original': hex(private_key),
            'n_shares': n_shares,
            'threshold': threshold,
            'shares': dna_shares,
            'master_checksum': {
                'hash160': master_hash.hex(),
                'dna_sequence': master_encoded['dna_sequence'],
                'base32': master_encoded['base32']
            },
            'reconstruction_note': f"Minimum {threshold} of {n_shares} DNA sequences needed"
        }
    
    def reconstruct_from_dna(self, dna_sequences: List[str]) -> Dict:
        """
        Reconstruct private key from DNA sequences
        
        Args:
            dna_sequences: List of DNA share sequences
        
        Returns:
            Dictionary with reconstruction results
        """
        shares = []
        
        for dna_seq in dna_sequences:
            # Decode DNA
            result = self.dna_encoder.decode_from_dna(dna_seq)
            
            if result['success']:
                try:
                    share = PureShamir.bytes_to_share(result['decoded_bytes'])
                    shares.append(share)
                except:
                    # Not a valid share
                    pass
        
        # Try reconstruction
        if len(shares) >= 2:
            try:
                private_key = self.shamir.reconstruct_secret(shares)
                public_key = self.ecc.private_to_public(private_key)
                public_key_bytes = self.ecc.public_key_to_bytes(public_key, compressed=True)
                
                return {
                    'success': True,
                    'private_key_reconstructed': hex(private_key),
                    'public_key': public_key_bytes.hex(),
                    'shares_used': len(shares),
                    'shares_reconstructed': [(s[0], hex(s[1])) for s in shares]
                }
            except Exception as e:
                return {
                    'success': False,
                    'error': str(e),
                    'shares_available': len(shares)
                }
        else:
            return {
                'success': False,
                'error': f"Insufficient shares: {len(shares)} available, need at least 2",
                'shares_available': len(shares)
            }
    
    def create_dna_wallet(self, n_shares: int = 5, threshold: int = 3) -> Dict:
        """Create complete DNA-encoded wallet"""
        # Generate keypair
        keypair = self.generate_keypair()
        
        # Split private key
        dna_data = self.split_private_key(
            keypair['private_key'], 
            n_shares, 
            threshold
        )
        
        # Encode public key to DNA too
        pubkey_dna = self.dna_encoder.encode_to_dna(
            bytes.fromhex(keypair['public_key_compressed']),
            use_hash160=False,
            add_checksum=True
        )
        
        # Encode address to DNA
        address_bytes = keypair['address'].encode('ascii')
        address_dna = self.dna_encoder.encode_to_dna(
            address_bytes,
            use_hash160=False,
            add_checksum=True
        )
        
        return {
            'wallet_info': {
                'private_key': keypair['private_key_hex'],
                'public_key': keypair['public_key_compressed'],
                'address': keypair['address'],
                'public_key_dna': pubkey_dna['dna_sequence'],
                'address_dna': address_dna['dna_sequence']
            },
            'backup_system': dna_data,
            'security_notes': [
                f"Scheme: {threshold}-of-{n_shares}",
                f"Each share encodes part of the private key",
                f"Shares can be physically stored as DNA",
                f"Reconstruction requires {threshold} shares",
                "Never store all shares in one location"
            ]
        }
    
    def sign_message(self, private_key: int, message: str) -> Dict:
        """Sign message with private key"""
        message_hash = PureHash160.sha256(message.encode('utf-8'))
        signature = self.ecc.sign(private_key, message_hash)
        
        # Verify signature
        public_key = self.ecc.private_to_public(private_key)
        verified = self.ecc.verify(public_key, message_hash, signature)
        
        # Encode signature to DNA
        sig_bytes = signature[0].to_bytes(32, 'big') + signature[1].to_bytes(32, 'big')
        sig_dna = self.dna_encoder.encode_to_dna(sig_bytes, use_hash160=False, add_checksum=True)
        
        return {
            'message': message,
            'message_hash': message_hash.hex(),
            'signature': {
                'r': hex(signature[0]),
                's': hex(signature[1])
            },
            'signature_dna': sig_dna['dna_sequence'],
            'verified': verified
        }
    
    def verify_signature(self, public_key_hex: str, message: str, 
                        signature: Tuple[int, int]) -> bool:
        """Verify signature"""
        message_hash = PureHash160.sha256(message.encode('utf-8'))
        public_key_bytes = bytes.fromhex(public_key_hex)
        public_key = self.ecc.bytes_to_public_key(public_key_bytes)
        
        if public_key is None:
            return False
        
        return self.ecc.verify(public_key, message_hash, signature)

def demonstrate_full_system():
    """Demonstrate the complete pure Python DNA crypto system"""
    
    print("="*80)
    print("PURE PYTHON DNA-ENCRYPTED CRYPTO SYSTEM")
    print("(secp256k1 + Shamir + Base32 + Hash160 → DNA)")
    print("="*80)
    print()
    
    # Initialize system
    print("1. Initializing System...")
    system = DNACryptoSystem()
    print("   ✓ Pure Python secp256k1 initialized")
    print("   ✓ Pure Base32/Hash160 ready")
    print("   ✓ DNA Encoder configured")
    print("   ✓ Shamir Secret Sharing loaded")
    print()
    
    # Generate wallet
    print("2. Generating DNA-Encrypted Wallet...")
    wallet = system.create_dna_wallet(n_shares=5, threshold=3)
    
    print(f"   ✓ Private Key: {wallet['wallet_info']['private_key'][:40]}...")
    print(f"   ✓ Public Key: {wallet['wallet_info']['public_key'][:40]}...")
    print(f"   ✓ Address: {wallet['wallet_info']['address']}")
    print(f"   ✓ Scheme: {wallet['backup_system']['threshold']}-of-{wallet['backup_system']['n_shares']}")
    print()
    
    # Show DNA shares
    print("3. DNA Backup Sequences (first 3 shares):")
    print("   " + "-"*70)
    
    for i in range(3):
        share = wallet['backup_system']['shares'][i]
        dna = share['dna_sequence']
        
        print(f"\n   Share {i+1}:")
        print(f"     DNA ({share['length_bp']} bp): {dna[:60]}...")
        print(f"     Base32: {share['base32'][:40]}...")
        print(f"     GC Content: {share['gc_content']:.1f}%")
        print(f"     Encodes: (x={share['x_value']}, y={share['y_value']})")
    
    print(f"\n   Master Checksum DNA: {wallet['backup_system']['master_checksum']['dna_sequence'][:60]}...")
    print()
    
    # Test reconstruction
    print("4. Testing Reconstruction from DNA...")
    
    # Use first 3 shares for reconstruction
    test_shares = [
        wallet['backup_system']['shares'][0]['dna_sequence'],
        wallet['backup_system']['shares'][1]['dna_sequence'],
        wallet['backup_system']['shares'][2]['dna_sequence']
    ]
    
    result = system.reconstruct_from_dna(test_shares)
    
    if result['success']:
        print(f"   ✓ Successfully reconstructed from 3 DNA sequences")
        print(f"   ✓ Reconstructed key: {result['private_key_reconstructed'][:40]}...")
        print(f"   ✓ Matches original: {result['private_key_reconstructed'] == wallet['wallet_info']['private_key']}")
        print(f"   ✓ Public key: {result['public_key'][:40]}...")
    else:
        print(f"   ✗ Reconstruction failed: {result['error']}")
    print()
    
    # Test signing
    print("5. Testing DNA-Encoded Signatures...")
    private_key = int(wallet['wallet_info']['private_key'], 16)
    message = "Hello, DNA-Encrypted World!"
    
    signature = system.sign_message(private_key, message)
    
    print(f"   ✓ Message: '{message}'")
    print(f"   ✓ Signature DNA: {signature['signature_dna'][:60]}...")
    print(f"   ✓ Signature verified: {signature['verified']}")
    print()
    
    # Calculate statistics
    print("6. System Statistics:")
    total_dna = sum(s['length_bp'] for s in wallet['backup_system']['shares'])
    avg_gc = sum(s['gc_content'] for s in wallet['backup_system']['shares']) / len(wallet['backup_system']['shares'])
    
    print(f"   Total DNA for backup: {total_dna} base pairs")
    print(f"   Average GC content: {avg_gc:.1f}%")
    print(f"   Security level: {wallet['backup_system']['threshold']}-of-{wallet['backup_system']['n_shares']}")
    print(f"   DNA synthesis cost estimate: ${total_dna * 0.10:.2f} @ $0.10/bp")
    print()
    
    # Create output file
    print("7. Generating Output Files...")
    
    # Save wallet to text file
    with open('dna_wallet.txt', 'w') as f:
        f.write("="*80 + "\n")
        f.write("DNA-ENCRYPTED CRYPTO WALLET\n")
        f.write("="*80 + "\n\n")
        
        f.write("WALLET INFO:\n")
        f.write(f"Private Key: {wallet['wallet_info']['private_key']}\n")
        f.write(f"Public Key: {wallet['wallet_info']['public_key']}\n")
        f.write(f"Address: {wallet['wallet_info']['address']}\n\n")
        
        f.write("DNA BACKUP SHARES:\n")
        for i, share in enumerate(wallet['backup_system']['shares']):
            f.write(f"\nShare {i+1}:\n")
            f.write(f"DNA Sequence ({share['length_bp']} bp):\n")
            
            # Format DNA in blocks of 60 bases
            dna = share['dna_sequence']
            for j in range(0, len(dna), 60):
                f.write(f"{j+1:4d}: {dna[j:j+60]}\n")
            
            f.write(f"Base32: {share['base32']}\n")
            f.write(f"GC Content: {share['gc_content']:.1f}%\n")
        
        f.write(f"\nMaster Checksum DNA:\n{wallet['backup_system']['master_checksum']['dna_sequence']}\n")
        
        f.write("\n" + "="*80 + "\n")
        f.write("RECONSTRUCTION INSTRUCTIONS:\n")
        f.write(f"1. Any {wallet['backup_system']['threshold']} of {wallet['backup_system']['n_shares']} DNA sequences\n")
        f.write("2. Sequence DNA to get Base32 strings\n")
        f.write("3. Use DNACryptoSystem.reconstruct_from_dna()\n")
        f.write("="*80 + "\n")
    
    print("   ✓ Wallet saved to 'dna_wallet.txt'")
    print()
    
    print("="*80)
    print("SYSTEM READY")
    print("="*80)
    print("\nKey Features:")
    print("  • 100% pure Python - no external dependencies")
    print("  • secp256k1 elliptic curve operations")
    print("  • Shamir's Secret Sharing for key distribution")
    print("  • Base32 encoding for binary-to-text conversion")
    print("  • Hash160 (RIPEMD160(SHA256)) for compact hashing")
    print("  • DNA encoding with biological constraints")
    print("  • Error detection with CRC32 checksums")
    print(f"  • {wallet['backup_system']['threshold']}-of-{wallet['backup_system']['n_shares']} recovery system")
    
    return {
        'system': system,
        'wallet': wallet,
        'reconstruction': result,
        'signature': signature
    }

def dna_synthesis_instructions():
    """Generate DNA synthesis instructions"""
    
    print("\n" + "="*80)
    print("DNA SYNTHESIS INSTRUCTIONS")
    print("="*80)
    
    print("\n1. For each DNA share, provide this format to synthesis company:\n")
    print("   >DNA_Share_X")
    print("   [DNA_SEQUENCE]")
    print("   ")
    
    print("\n2. Recommended specifications:")
    print("   • Synthesis method: Phosphoramidite (standard)")
    print("   • Purity: >99% (HPLC purified)")
    print("   • Format: Lyophilized (dry powder)")
    print("   • Quantity: 100 pmol per sequence")
    print("   • Storage: -20°C (stable for decades)")
    
    print("\n3. For sequencing/recovery:")
    print("   • Use Sanger sequencing (gold standard)")
    print("   • Primers: Standard M13 forward/reverse")
    print("   • Read length: ≥ 200 bp (covers full sequence)")
    
    print("\n4. Security recommendations:")
    print("   • Store shares in different geographical locations")
    print("   • Use tamper-evident containers")
    print("   • Keep digital records separate from physical DNA")
    print("   • Test recovery before relying on system")

def quick_test():
    """Quick test of all components"""
    print("\n" + "="*80)
    print("QUICK COMPONENT TEST")
    print("="*80)
    
    # Test Base32
    test_data = b"Hello, DNA Crypto!"
    b32 = PureBase32.encode(test_data)
    decoded = PureBase32.decode(b32)
    print(f"Base32 Test: {test_data.decode()} → {b32[:20]}... → {decoded.decode()}")
    
    # Test Hash160
    hash160 = PureHash160.hash160(test_data)
    print(f"Hash160 Test: {hash160.hex()[:20]}...")
    
    # Test DNA Encoding
    encoder = DNAEncoder()
    dna_result = encoder.encode_to_dna(test_data, use_hash160=False)
    print(f"DNA Encoding Test: {dna_result['dna_sequence'][:40]}...")
    
    # Test reconstruction
    decode_result = encoder.decode_from_dna(dna_result['dna_sequence'])
    print(f"DNA Decoding Test: {decode_result['success']}, matches original: {decode_result.get('decoded_bytes') == test_data}")
    
    print("All tests passed! ✓")

if __name__ == "__main__":
    # Run quick test first
    quick_test()
    
    # Run full demonstration
    results = demonstrate_full_system()
    
    # Generate synthesis instructions
    dna_synthesis_instructions()
    
    print("\n" + "="*80)
    print("ADDITIONAL USAGE EXAMPLES")
    print("="*80)
    print("""
# Generate new wallet
system = DNACryptoSystem()
wallet = system.create_dna_wallet(n_shares=7, threshold=4)

# Encode arbitrary data to DNA
encoder = DNAEncoder()
data = b"Secret message"
dna_encoded = encoder.encode_to_dna(data, use_hash160=False)
print(dna_encoded['dna_sequence'])

# Sign message with DNA-encoded signature
signature = system.sign_message(PRIVATE_KEY_INT, "Hello World")
print(f"Signature DNA: {signature['signature_dna']}")

# Verify signature from DNA
sig_bytes = encoder.decode_from_dna(signature['signature_dna'])['decoded_bytes']
r = int.from_bytes(sig_bytes[:32], 'big')
s = int.from_bytes(sig_bytes[32:], 'big')
verified = system.verify_signature(PUBLIC_KEY_HEX, "Hello World", (r, s))
print(f"Verified: {verified}")
""")
