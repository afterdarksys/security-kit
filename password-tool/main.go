package main

import (
	"bufio"
	"crypto/rand"
	"flag"
	"fmt"
	"math/big"
	"os"
	"strings"
	"unicode"
)

type PasswordStrength struct {
	Score       int
	Level       string
	Length      int
	HasUpper    bool
	HasLower    bool
	HasDigit    bool
	HasSpecial  bool
	Entropy     float64
	Feedback    []string
}

const (
	lowercase = "abcdefghijklmnopqrstuvwxyz"
	uppercase = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
	digits    = "0123456789"
	special   = "!@#$%^&*()_+-=[]{}|;:,.<>?"
)

func main() {
	// Flags for generation
	generateFlag := flag.Bool("generate", false, "Generate a password")
	lengthFlag := flag.Int("length", 16, "Password length")
	noUpperFlag := flag.Bool("no-upper", false, "Exclude uppercase letters")
	noLowerFlag := flag.Bool("no-lower", false, "Exclude lowercase letters")
	noDigitsFlag := flag.Bool("no-digits", false, "Exclude digits")
	noSpecialFlag := flag.Bool("no-special", false, "Exclude special characters")
	countFlag := flag.Int("count", 1, "Number of passwords to generate")

	// Flags for analysis
	analyzeFlag := flag.String("analyze", "", "Analyze password strength")
	interactiveFlag := flag.Bool("interactive", false, "Interactive mode")

	flag.Parse()

	if *generateFlag {
		generatePasswords(*lengthFlag, *countFlag, !*noUpperFlag, !*noLowerFlag, !*noDigitsFlag, !*noSpecialFlag)
	} else if *analyzeFlag != "" {
		analyzePassword(*analyzeFlag)
	} else if *interactiveFlag {
		interactiveMode()
	} else {
		showHelp()
	}
}

func showHelp() {
	fmt.Println("Password Strength Analyzer & Generator")
	fmt.Println("======================================")
	fmt.Println("\nGenerate passwords:")
	fmt.Println("  -generate              Generate password(s)")
	fmt.Println("  -length <n>            Length (default: 16)")
	fmt.Println("  -count <n>             Number of passwords (default: 1)")
	fmt.Println("  -no-upper              Exclude uppercase")
	fmt.Println("  -no-lower              Exclude lowercase")
	fmt.Println("  -no-digits             Exclude digits")
	fmt.Println("  -no-special            Exclude special characters")
	fmt.Println("\nAnalyze password:")
	fmt.Println("  -analyze <password>    Analyze strength")
	fmt.Println("  -interactive           Interactive mode")
	fmt.Println("\nExamples:")
	fmt.Println("  password-tool -generate")
	fmt.Println("  password-tool -generate -length 20 -count 5")
	fmt.Println("  password-tool -analyze 'MyP@ssw0rd'")
	fmt.Println("  password-tool -interactive")
}

func generatePasswords(length, count int, useUpper, useLower, useDigits, useSpecial bool) {
	charset := ""
	if useLower {
		charset += lowercase
	}
	if useUpper {
		charset += uppercase
	}
	if useDigits {
		charset += digits
	}
	if useSpecial {
		charset += special
	}

	if charset == "" {
		fmt.Println("Error: Must include at least one character type")
		return
	}

	fmt.Printf("Generating %d password(s) with length %d:\n\n", count, length)

	for i := 0; i < count; i++ {
		password := generatePassword(length, charset)
		fmt.Printf("[%d] %s\n", i+1, password)

		// Show strength for first password
		if i == 0 && count == 1 {
			fmt.Println()
			strength := analyzePasswordStrength(password)
			displayStrength(strength)
		}
	}
}

func generatePassword(length int, charset string) string {
	password := make([]byte, length)
	charsetLen := big.NewInt(int64(len(charset)))

	for i := 0; i < length; i++ {
		n, _ := rand.Int(rand.Reader, charsetLen)
		password[i] = charset[n.Int64()]
	}

	return string(password)
}

func analyzePassword(password string) {
	strength := analyzePasswordStrength(password)
	displayStrength(strength)
}

func analyzePasswordStrength(password string) PasswordStrength {
	strength := PasswordStrength{
		Length: len(password),
	}

	// Check character types
	for _, char := range password {
		if unicode.IsUpper(char) {
			strength.HasUpper = true
		} else if unicode.IsLower(char) {
			strength.HasLower = true
		} else if unicode.IsDigit(char) {
			strength.HasDigit = true
		} else {
			strength.HasSpecial = true
		}
	}

	// Calculate score (0-100)
	score := 0

	// Length scoring
	if strength.Length >= 8 {
		score += 20
	}
	if strength.Length >= 12 {
		score += 10
	}
	if strength.Length >= 16 {
		score += 10
	}
	if strength.Length >= 20 {
		score += 10
	}

	// Character variety
	if strength.HasLower {
		score += 10
	}
	if strength.HasUpper {
		score += 10
	}
	if strength.HasDigit {
		score += 10
	}
	if strength.HasSpecial {
		score += 20
	}

	strength.Score = score

	// Determine level
	if score < 30 {
		strength.Level = "Very Weak"
	} else if score < 50 {
		strength.Level = "Weak"
	} else if score < 70 {
		strength.Level = "Medium"
	} else if score < 90 {
		strength.Level = "Strong"
	} else {
		strength.Level = "Very Strong"
	}

	// Calculate entropy
	charsetSize := 0
	if strength.HasLower {
		charsetSize += 26
	}
	if strength.HasUpper {
		charsetSize += 26
	}
	if strength.HasDigit {
		charsetSize += 10
	}
	if strength.HasSpecial {
		charsetSize += 32
	}

	if charsetSize > 0 {
		// Entropy = log2(charset^length)
		strength.Entropy = float64(strength.Length) * (logBase2(float64(charsetSize)))
	}

	// Generate feedback
	strength.Feedback = generateFeedback(strength)

	return strength
}

func logBase2(x float64) float64 {
	// Simple log2 approximation
	if x <= 0 {
		return 0
	}
	log := 0.0
	for x >= 2 {
		x /= 2
		log++
	}
	return log
}

func generateFeedback(strength PasswordStrength) []string {
	feedback := []string{}

	if strength.Length < 8 {
		feedback = append(feedback, "❌ Password is too short (minimum 8 characters)")
	} else if strength.Length < 12 {
		feedback = append(feedback, "⚠️  Consider using at least 12 characters")
	} else {
		feedback = append(feedback, "✓ Good length")
	}

	if !strength.HasUpper {
		feedback = append(feedback, "❌ Add uppercase letters")
	}
	if !strength.HasLower {
		feedback = append(feedback, "❌ Add lowercase letters")
	}
	if !strength.HasDigit {
		feedback = append(feedback, "❌ Add numbers")
	}
	if !strength.HasSpecial {
		feedback = append(feedback, "⚠️  Add special characters for stronger password")
	}

	if strength.Score >= 70 {
		feedback = append(feedback, "✓ Good character variety")
	}

	return feedback
}

func displayStrength(strength PasswordStrength) {
	fmt.Println("=== Password Strength Analysis ===\n")
	fmt.Printf("Length:         %d characters\n", strength.Length)
	fmt.Printf("Entropy:        %.1f bits\n", strength.Entropy)
	fmt.Printf("Strength:       %s (%d/100)\n", strength.Level, strength.Score)

	// Visual strength bar
	barLength := 20
	filled := strength.Score * barLength / 100
	bar := "["
	for i := 0; i < barLength; i++ {
		if i < filled {
			bar += "█"
		} else {
			bar += "░"
		}
	}
	bar += "]"
	fmt.Printf("                %s\n\n", bar)

	fmt.Println("Character Types:")
	fmt.Printf("  Lowercase:    %v\n", formatBool(strength.HasLower))
	fmt.Printf("  Uppercase:    %v\n", formatBool(strength.HasUpper))
	fmt.Printf("  Digits:       %v\n", formatBool(strength.HasDigit))
	fmt.Printf("  Special:      %v\n", formatBool(strength.HasSpecial))

	if len(strength.Feedback) > 0 {
		fmt.Println("\nRecommendations:")
		for _, fb := range strength.Feedback {
			fmt.Printf("  %s\n", fb)
		}
	}
}

func formatBool(b bool) string {
	if b {
		return "✓ Yes"
	}
	return "✗ No"
}

func interactiveMode() {
	fmt.Println("Password Tool - Interactive Mode")
	fmt.Println("=================================")
	fmt.Println("Commands: analyze <password>, generate [length], help, exit")
	fmt.Println()

	scanner := bufio.NewScanner(os.Stdin)
	for {
		fmt.Print("> ")
		if !scanner.Scan() {
			break
		}

		input := strings.TrimSpace(scanner.Text())
		if input == "" {
			continue
		}

		parts := strings.Fields(input)
		command := parts[0]

		switch command {
		case "analyze", "a":
			if len(parts) < 2 {
				fmt.Println("Usage: analyze <password>")
				continue
			}
			password := strings.Join(parts[1:], " ")
			analyzePassword(password)
			fmt.Println()

		case "generate", "g":
			length := 16
			if len(parts) >= 2 {
				fmt.Sscanf(parts[1], "%d", &length)
			}
			generatePasswords(length, 1, true, true, true, true)
			fmt.Println()

		case "help", "h":
			fmt.Println("Commands:")
			fmt.Println("  analyze <password>  - Analyze password strength")
			fmt.Println("  generate [length]   - Generate password (default: 16)")
			fmt.Println("  help                - Show this help")
			fmt.Println("  exit                - Exit")
			fmt.Println()

		case "exit", "quit", "q":
			fmt.Println("Goodbye!")
			return

		default:
			fmt.Println("Unknown command. Type 'help' for available commands.")
		}
	}
}
