import string
import secrets
import math
import bcrypt

def calculate_entropy(password):
    """Estimate password entropy in bits"""
    if not password:
        return 0
    size = 0
    if any(c.islower() for c in password):
        size += 26
    if any(c.isupper() for c in password):
        size += 26
    if any(c.isdigit() for c in password):
        size += 10
    if any(c in string.punctuation for c in password):
        size += len(string.punctuation)

    return len(password) * math.log2(size) if size > 0 else 0


def check_strength(password):
    """Give a rating to password"""
    entropy = calculate_entropy(password)
    if entropy < 28:
        return "Very Weak"
    elif entropy < 36:
        return "Weak"
    elif entropy < 60:
        return "Medium"
    elif entropy < 128:
        return "Strong"
    else:
        return "Very Strong"


def password_tips(password):
    """Simple tips to make password better"""
    tips = []
    if len(password) < 12:
        tips.append("Use at least 12 characters.")
    if not any(c.islower() for c in password):
        tips.append("Add lowercase letters.")
    if not any(c.isupper() for c in password):
        tips.append("Add uppercase letters.")
    if not any(c.isdigit() for c in password):
        tips.append("Add some numbers.")
    if not any(c in string.punctuation for c in password):
        tips.append("Add symbols like !@#$%")
    if not tips:
        tips.append("Good job! Your password is strong.")
    return tips


def generate_password(length=12):
    """Create a secure random password"""
    all_chars = string.ascii_letters + string.digits + string.punctuation
    password = ''.join(secrets.choice(all_chars) for _ in range(length))
    return password


def hash_password(password):
    """Encrypt password using bcrypt"""
    if isinstance(password, str):
        password = password.encode()
    salt = bcrypt.gensalt()
    hashed = bcrypt.hashpw(password, salt)
    return hashed


def verify_password(password, hashed):
    """Verify if password matches hash"""
    if isinstance(password, str):
        password = password.encode()
    return bcrypt.checkpw(password, hashed)


def main():
    while True:
        print("\n--- Password Security Tool ---")
        print("1. Check Password Strength")
        print("2. Generate Secure Password")
        print("3. Hash Password")
        print("4. Verify Password")
        print("5. Exit")

        choice = input("Choose an option: ")

        if choice == '1':
            pwd = input("Enter password to check: ")
            print(f"Entropy: {calculate_entropy(pwd):.2f} bits")
            print(f"Strength: {check_strength(pwd)}")
            print("Tips:")
            for t in password_tips(pwd):
                print(" -", t)

        elif choice == '2':
            length = int(input("Enter length (default 12): ") or 12)
            pwd = generate_password(length)
            print("Generated Password:", pwd)
            print(f"Entropy: {calculate_entropy(pwd):.2f} bits")
            print(f"Strength: {check_strength(pwd)}")

        elif choice == '3':
            pwd = input("Enter password to hash: ")
            hashed = hash_password(pwd)
            print("Hashed Password:", hashed.decode())

        elif choice == '4':
            pwd = input("Enter password: ")
            hash_val = input("Enter bcrypt hash: ").encode()
            if verify_password(pwd, hash_val):
                print("Password Match ✅")
            else:
                print("Password does NOT match ❌")

        elif choice == '5':
            print("Exiting... Stay secure! 🔒")
            break

        else:
            print("Invalid choice. Try again.")


if __name__ == "__main__":
    main()
