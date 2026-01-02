# DNA-Vault
## DNA-secured Cryptocurrency Vault

A revolutionary pure-Python cryptocurrency security system that encodes private keys into synthetic DNA sequences for ultra-long-term storage.

## 🧬 Features

- **Pure Python Implementation**: No external dependencies (uses only standard library: hashlib, secrets, base64)
- **secp256k1 Elliptic Curve Cryptography**: Industry-standard Bitcoin-compatible key generation
- **Shamir's Secret Sharing**: Split keys into multiple shares (default: 3-of-5 threshold)
- **DNA Sequence Encoding**: Convert cryptographic keys into synthesizable DNA sequences
- **Physical Security**: Store keys as actual DNA molecules, immune to digital attacks
- **Error Detection**: Built-in CRC32 checksums for data integrity
- **Long-term Storage**: DNA stable for 10,000+ years under proper storage conditions

## 🚀 Quick Start

```python
from dna_crypto import DNACryptoSystem

# Initialize the system
system = DNACryptoSystem()

# Create a new DNA-encoded wallet
wallet = system.create_dna_wallet(n_shares=5, threshold=3)

# Print wallet info
print(f"Address: {wallet['wallet_info']['address']}")
print(f"Public Key: {wallet['wallet_info']['public_key']}")

# View DNA shares (each ~342 base pairs)
for share in wallet['backup_system']['shares']:
    print(f"\nShare {share['share_id']}:")
    print(f"DNA: {share['dna_sequence'][:60]}...")
    print(f"GC Content: {share['gc_content']:.1f}%")

# Reconstruct from any 3 shares
dna_sequences = [
    wallet['backup_system']['shares'][0]['dna_sequence'],
    wallet['backup_system']['shares'][1]['dna_sequence'],
    wallet['backup_system']['shares'][2]['dna_sequence']
]

result = system.reconstruct_from_dna(dna_sequences)
if result['success']:
    print(f"\n✓ Private key reconstructed!")
    print(f"Key: {result['private_key_reconstructed']}")
```

## 📖 How It Works

### 1. Key Generation
- Generates secp256k1 private/public keypair
- Creates Bitcoin-style address using Hash160 (RIPEMD160(SHA256))

### 2. Secret Sharing
- Splits private key using Shamir's Secret Sharing algorithm
- Default: 5 shares with 3 required for reconstruction
- Each share is mathematically independent

### 3. DNA Encoding
- Converts each share to Base32 encoding
- Maps Base32 characters to 3-base DNA codons
- Adds CRC32 checksums for error detection
- Produces ~342 base pair DNA sequence per share

### 4. Physical Storage
- DNA sequences can be synthesized by companies like Twist Bioscience or IDT
- Store in geographically distributed locations
- Stable at -20°C for millennia

### 5. Recovery
- Sequence DNA using Sanger or NGS methods
- Reconstruct shares from DNA sequences
- Recover private key with threshold number of shares

## 🔬 DNA Synthesis Instructions

Each DNA share should be ordered as a custom oligo:

```
Format: Linear DNA oligonucleotide
Length: ~342 base pairs
Synthesis: Standard phosphoramidite chemistry
Purification: HPLC (>99% purity)
Quantity: 100 pmol
Storage: Lyophilized at -20°C
```

**Estimated cost**: ~$35-50 per share (at $0.10/bp)

## 🔐 Security Features

- **Threshold Cryptography**: No single share reveals any information about the key
- **Physical Isolation**: DNA stored offline, immune to cyber attacks
- **Geographic Distribution**: Store shares in separate locations
- **Error Detection**: CRC32 checksums catch DNA sequencing errors
- **Deterministic Encoding**: Same key always produces same DNA sequence

## 🧪 Testing

Run the built-in demonstration:

```bash
python3 dna_crypto.py
```

This will:
1. Run component tests (Base32, Hash160, DNA encoding)
2. Generate a sample wallet
3. Display DNA backup sequences
4. Test reconstruction from DNA
5. Verify digital signatures
6. Save wallet details to `dna_wallet.txt`

## 📊 Technical Specifications

| Component | Details |
|-----------|---------|
| Elliptic Curve | secp256k1 (Bitcoin-compatible) |
| Hash Function | SHA256 + RIPEMD160 |
| Secret Sharing | Shamir's algorithm over finite field |
| DNA Encoding | 3-base codons (32 unique) |
| Share Size | 342 base pairs (~64 bytes data + checksum) |
| GC Content | ~20% (optimal for synthesis) |
| Error Detection | CRC32 (32-bit checksum) |

## ⚠️ Important Notes

- **DO NOT** store all shares together
- **DO NOT** expose shares publicly
- **TEST** recovery before relying on the system
- **VERIFY** DNA synthesis quality with sequencing
- Store digital backups separately from DNA
- Consider tamper-evident containers for physical DNA

## 🌍 Use Cases

- **Long-term Cold Storage**: Cryptocurrency held for decades
- **Estate Planning**: Distributed inheritance mechanism
- **Corporate Security**: Multi-party key custody
- **Research Archives**: Crypto assets for future generations
- **Disaster Recovery**: Geographic redundancy against catastrophic loss

## 📝 License

See LICENSE file for details.

## 🤝 Contributing

This is a security-critical system. All contributions should be thoroughly reviewed and tested.

## ⚡ Limitations

- DNA synthesis has ~1 in 10,000 error rate per base
- Sequencing accuracy varies by technology (Sanger: 99.9%, NGS: 99%)
- DNA degradation occurs over time without proper storage
- Synthesis costs currently ~$0.10 per base pair
- Not recommended as sole backup method

## 🔗 References

- [secp256k1 Curve](https://en.bitcoin.it/wiki/Secp256k1)
- [Shamir's Secret Sharing](https://en.wikipedia.org/wiki/Shamir%27s_Secret_Sharing)
- [DNA Data Storage](https://en.wikipedia.org/wiki/DNA_digital_data_storage)
- [Base32 Encoding (RFC 4648)](https://tools.ietf.org/html/rfc4648)

---

**⚠️ WARNING**: This is experimental software. Always maintain multiple backup methods for cryptocurrency private keys. Test thoroughly before using with real assets.
