# Password Strength Analyzer & Generator

Analyze password strength and generate secure passwords with customizable options.

## Features

### Password Generation
- Cryptographically secure random generation
- Customizable length
- Control character types (uppercase, lowercase, digits, special)
- Generate multiple passwords at once
- Automatic strength analysis

### Password Analysis
- Strength scoring (0-100)
- Entropy calculation
- Character type detection
- Visual strength indicator
- Actionable recommendations

## Usage

```bash
go run main.go [flags]
```

Or build:
```bash
go build -o password-tool
./password-tool [flags]
```

## Commands

### Generate passwords
```bash
# Generate a secure 16-character password
./password-tool -generate

# Generate 5 passwords of 20 characters each
./password-tool -generate -length 20 -count 5

# Generate without special characters
./password-tool -generate -no-special

# Generate with only letters and numbers
./password-tool -generate -no-special -length 12
```

### Analyze password strength
```bash
./password-tool -analyze 'MyP@ssw0rd123'
```

### Interactive mode
```bash
./password-tool -interactive
```

## Example Output

### Generation
```
Generating 1 password(s) with length 16:

[1] X9#mK2$pL5@nQ8!v

=== Password Strength Analysis ===

Length:         16 characters
Entropy:        96.0 bits
Strength:       Very Strong (90/100)
                [████████████████████]

Character Types:
  Lowercase:    ✓ Yes
  Uppercase:    ✓ Yes
  Digits:       ✓ Yes
  Special:      ✓ Yes

Recommendations:
  ✓ Good length
  ✓ Good character variety
```

### Analysis
```
=== Password Strength Analysis ===

Length:         8 characters
Entropy:        48.0 bits
Strength:       Medium (60/100)
                [████████████░░░░░░░░]

Character Types:
  Lowercase:    ✓ Yes
  Uppercase:    ✓ Yes
  Digits:       ✓ Yes
  Special:      ✗ No

Recommendations:
  ⚠️  Consider using at least 12 characters
  ⚠️  Add special characters for stronger password
```

## Interactive Mode

```
> generate 20
Generating 1 password(s) with length 20:
[1] K9$mX2#pL5@nQ8!vT4%y

> analyze password123
=== Password Strength Analysis ===
[shows analysis]

> help
Commands:
  analyze <password>  - Analyze password strength
  generate [length]   - Generate password (default: 16)
  help                - Show this help
  exit                - Exit
```

## Flags

- `-generate` - Generate password(s)
- `-length <n>` - Password length (default: 16)
- `-count <n>` - Number of passwords (default: 1)
- `-no-upper` - Exclude uppercase letters
- `-no-lower` - Exclude lowercase letters
- `-no-digits` - Exclude digits
- `-no-special` - Exclude special characters
- `-analyze <password>` - Analyze password strength
- `-interactive` - Interactive mode

## Strength Scoring

- **Very Weak** (0-29): Too short or limited character types
- **Weak** (30-49): Basic password, easily crackable
- **Medium** (50-69): Decent but could be improved
- **Strong** (70-89): Good password
- **Very Strong** (90-100): Excellent password

## Security Notes

- Uses `crypto/rand` for cryptographically secure random generation
- Entropy calculated based on character set size and length
- Recommendations follow NIST guidelines
- Generated passwords never stored or logged
