# Password Generator & Strength Analyzer

Generate cryptographically secure passwords and analyze password strength with entropy calculations.

## Features

- Cryptographically secure random password generation
- Passphrase generation (memorable multi-word passwords)
- Password strength analysis with entropy calculation
- Customizable character sets
- Multiple password generation
- Exclude ambiguous characters
- Time-to-crack estimates

## Usage

Generate default password (16 characters):
```bash
./passgen.py
```

Generate longer password:
```bash
./passgen.py -l 24
```

Generate multiple passwords:
```bash
./passgen.py -n 5
```

Generate without symbols:
```bash
./passgen.py --no-symbols
```

Exclude ambiguous characters:
```bash
./passgen.py --exclude-ambiguous
```

Generate passphrase:
```bash
./passgen.py --passphrase
./passgen.py --passphrase --words 5
```

Analyze password strength:
```bash
./passgen.py --analyze "MyP@ssw0rd123"
```

## Example Output

```bash
$ ./passgen.py
K7#mPq!xR2@nWzL9

============================================================
PASSWORD STRENGTH ANALYSIS
============================================================
Length: 16 characters
Entropy: 105.3 bits

Character Types:
  Lowercase: ✓
  Uppercase: ✓
  Digits: ✓
  Symbols: ✓

Strength Score: 10/10
Overall Strength: VERY STRONG

Estimated Time to Crack:
  Billions of years
```

```bash
$ ./passgen.py --passphrase
crystal-harmony-voyage-thunder-7342

============================================================
PASSWORD STRENGTH ANALYSIS
============================================================
Length: 36 characters
Entropy: 77.4 bits
...
```

```bash
$ ./passgen.py --analyze "password123"

============================================================
PASSWORD STRENGTH ANALYSIS
============================================================
Length: 11 characters
Entropy: 39.1 bits

Character Types:
  Lowercase: ✓
  Uppercase: ✗
  Digits: ✓
  Symbols: ✗

⚠ Weak Patterns Detected:
  - Sequential numbers
  - Common/weak password

Strength Score: 3/10
Overall Strength: WEAK

Estimated Time to Crack:
  ~9 minutes
```

## Password Strength Criteria

The analyzer evaluates passwords based on:

- **Length**: Longer is better (8+, 12+, 16+ chars)
- **Character diversity**: Lowercase, uppercase, digits, symbols
- **Entropy**: Randomness measure in bits
- **Patterns**: Detection of weak patterns (repeats, sequences, common passwords)
- **Time to crack**: Estimated at 1 billion guesses/second

## Options

- `-l, --length`: Password length (default: 16)
- `-n, --count`: Number of passwords to generate
- `--no-lowercase`: Exclude lowercase letters
- `--no-uppercase`: Exclude uppercase letters
- `--no-digits`: Exclude digits
- `--no-symbols`: Exclude symbols
- `--exclude-ambiguous`: Exclude l, I, O, 0, 1
- `--passphrase`: Generate passphrase
- `--words`: Number of words in passphrase (default: 4)
- `--analyze`: Analyze given password

## Security Notes

- Uses `secrets` module for cryptographically secure random generation
- Entropy >= 60 bits is considered strong
- Entropy >= 80 bits is considered very strong
- Passphrases are more memorable but still secure
- Never reuse passwords across services
