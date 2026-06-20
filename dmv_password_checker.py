"""
    Walker Yturbides
    CY5003 Spring 2026
    February 20, 2026

    dmv_password_checker.py | DMV License Renewal Password Checker
    
    Primary / main module. Collects DMV applicant information and a
    proposed account password, then calls the imported password_policy
    module to assess strength and report the result.

    Imports
    -------
        password_policy  — standalone module (password_policy.py).
            load_common_passwords()
            score_password()
            NIST_MIN_LENGTH, MAX_PASSWORD_LENGTH, MAX_SCORE

    Three input validation strategies (mirrors input_validation.py):
        1. Type Checking    — isinstance() guards on every collected value.
        2. Range Checking   — age and birth year must be within DMV-valid
                              numeric ranges.
        3. Length Validation — name and username fields must fall within
                              defined character-count bounds.

    The program loops until the user types 'e' at any prompt.
"""

# Standard string library
import string

# Local standalone module (must be in the same directory or on sys.path)
import password_policy as pp


# Display Helpers
DIVIDER = "=" * 60
THIN    = "-" * 60

# DMV-specific validation constants

AGE_MIN: int = 16           # Minimum age for a driver's license
AGE_MAX: int = 120          # Reasonable upper bound

BIRTH_YEAR_MIN: int = 1900
BIRTH_YEAR_MAX: int = 2009  # Must be at least 16 to apply (as of 2025)

NAME_MIN: int = 2
NAME_MAX: int = 30

USERNAME_MIN: int = 3
USERNAME_MAX: int = 20

EXIT_COMMAND: str = "e"


# Input Validation Helpers

def validate_name(value: str, label: str) -> str:
    """
    Function -- validate_name
        Applies three validation strategies to a name field.
    Parameters:
        value -- Raw string entered by the user.
        label -- Human-readable field label for error messages.
    Returns:
        Stripped, validated name string.
    Raises:
        TypeError  -- (1) Type Checking: value is not a str.
        ValueError -- (2) Length Validation: outside NAME_MIN / NAME_MAX.
                      (3) Pattern Checking: contains non-alphabetic chars.
    """
    # 1. Type Checking
    if not isinstance(value, str):
        raise TypeError(f"{label} must be a string, got {type(value).__name__}.")

    value = value.strip()

    # 2. Length Validation
    if len(value) < NAME_MIN or len(value) > NAME_MAX:
        raise ValueError(
            f"{label} must be between {NAME_MIN} and {NAME_MAX} characters."
        )

    # 3. Pattern / Content Checking
    allowed = set(string.ascii_letters + "-'")
    if not all(c in allowed for c in value):
        raise ValueError(
            f"{label} may only contain letters, hyphens, or apostrophes."
        )

    return value


def validate_username(value: str) -> str:
    """
    Function -- validate_username
        Validates a DMV account username.
    Parameters:
        value -- Raw string entered by the user.
    Returns:
        Stripped, validated username string.
    Raises:
        TypeError  -- (1) Type Checking.
        ValueError -- (2) Length Validation.
                      (3) Pattern Checking: must be alphanumeric + underscore.
    """
    # 1. Type Checking
    if not isinstance(value, str):
        raise TypeError(f"Username must be a string, got {type(value).__name__}.")

    value = value.strip()

    # 2. Length Validation
    if len(value) < USERNAME_MIN or len(value) > USERNAME_MAX:
        raise ValueError(
            f"Username must be between {USERNAME_MIN} and {USERNAME_MAX} characters."
        )

    # 3. Pattern Checking — alphanumeric + underscores only
    allowed = set(string.ascii_letters + string.digits + "_")
    if not all(c in allowed for c in value):
        raise ValueError(
            "Username may only contain letters, digits, and underscores."
        )

    return value


def validate_age(value: str) -> int:
    """
    Function -- validate_age
        Validates age for a DMV license renewal application.
    Parameters:
        value -- Raw string entered by the user.
    Returns:
        Validated age as an integer.
    Raises:
        TypeError  -- (1) Type Checking: input is not digit-only string.
        ValueError -- (2) Range Checking: outside AGE_MIN / AGE_MAX.
    """
    # 1. Type Checking — must be a digit-only string before int conversion
    if not isinstance(value, str):
        raise TypeError(f"Age input must be a string, got {type(value).__name__}.")
    if not value.strip().isdigit():
        raise TypeError("Age must be a whole number (digits only).")

    age = int(value.strip())

    # 2. Range Checking
    if age < AGE_MIN or age > AGE_MAX:
        raise ValueError(
            f"Age must be between {AGE_MIN} and {AGE_MAX} for a license renewal."
        )

    return age


def validate_birth_year(value: str) -> str:
    """
    Function -- validate_birth_year
        Validates a 4-digit birth year.
    Parameters:
        value -- Raw string entered by the user.
    Returns:
        Validated birth year as a string (kept as str for substring matching
        in the personal-info check inside password_policy).
    Raises:
        TypeError  -- (1) Type Checking: not digit-only.
        ValueError -- (2) Length Validation: not exactly 4 digits.
                      (3) Range Checking: outside BIRTH_YEAR_MIN / MAX.
    """
    # 1. Type Checking
    if not isinstance(value, str):
        raise TypeError(f"Birth year must be a string, got {type(value).__name__}.")
    if not value.strip().isdigit():
        raise TypeError("Birth year must be digits only.")

    value = value.strip()

    # 2. Length Validation — must be exactly 4 digits
    if len(value) != 4:
        raise ValueError("Birth year must be exactly 4 digits (e.g., 1998).")

    year = int(value)

    # 3. Range Checking
    if year < BIRTH_YEAR_MIN or year > BIRTH_YEAR_MAX:
        raise ValueError(
            f"Birth year must be between {BIRTH_YEAR_MIN} and {BIRTH_YEAR_MAX}."
        )

    return value


def validate_password(value: str) -> str:
    """
    Function -- validate_password
        Structural validation of the raw password string before it is
        passed to the password_policy module for strength analysis.
    Parameters:
        value -- Raw password string entered by the user.
    Returns:
        Validated password string.
    Raises:
        TypeError  -- (1) Type Checking: not a str.
        ValueError -- (2) Length Validation: empty or over max.
                      (3) Pattern Checking: contains non-printable chars.
    """
    # 1. Type Checking
    if not isinstance(value, str):
        raise TypeError(f"Password must be a string, got {type(value).__name__}.")

    # 2. Length Validation
    if len(value) == 0:
        raise ValueError("Password cannot be empty.")
    if len(value) > pp.MAX_PASSWORD_LENGTH:
        raise ValueError(
            f"Password must not exceed {pp.MAX_PASSWORD_LENGTH} characters."
        )

    # 3. Pattern / Content Checking — reject control / non-printable chars
    if not all(c in string.printable for c in value):
        raise ValueError("Password contains non-printable characters.")

    return value




def print_report(result: pp.PasswordResult) -> None:
    """
    Function -- print_report
        Prints a formatted password strength report to the console.
    Parameters:
        result -- PasswordResult namedtuple from password_policy.score_password().
    """
    print("\n" + DIVIDER)
    print("  PASSWORD STRENGTH REPORT")
    print(DIVIDER)
    print(f"  {result.detail}")
    print(THIN)

    if result.passed:
        print("  ✓  Passed Criteria:")
        for item in result.passed:
            print(f"       • {item}")

    if result.personal_hits:
        print("  ⚠  Personal Info Warnings (NIST §5.1.1):")
        for hit in result.personal_hits:
            print(f"       • {hit}")

    if result.failed:
        print("  ✗  Failed / Suggestions:")
        for item in result.failed:
            print(f"       • {item}")

    print(THIN)
    if result.acceptable:
        print("  → Password ACCEPTED for DMV account creation.")
    else:
        print("  → Password REJECTED. Please choose a different password.")
    print(DIVIDER + "\n")


# Input Loop Helper
def prompt(label: str) -> str:
    """
    Function -- prompt
        Wraps input() and raises SystemExit if the user types the exit
        command, ending the program cleanly from any prompt in the loop.
    Parameters:
        label -- Display label shown before the input cursor.
    Returns:
        Raw user input string (not stripped — validators handle that).
    Raises:
        SystemExit -- If the user types EXIT_COMMAND.
    """
    raw = input(f"  {label}: ")
    if raw.strip().lower() == EXIT_COMMAND:
        print(f"\n  Exiting DMV Password Checker. Drive safe!\n")
        print("This Python program checks the strength of a password." \
        "Programmed byWalker Yturbides on February 20, 2026")
        raise SystemExit(0)
    return raw


# License renewal eligibility check 
def _validate_license_renewal(age: int, last_name: str) -> str:
    """
    Function -- _validate_license_renewal
        Validates age and last name for DMV license renewal eligibility.
        Carried forward from input_validation.py to preserve the original
        validation demonstration within the same program.
    Parameters:
        age       -- Applicant's age (already validated as int).
        last_name -- Applicant's last name (already validated as str).
    Returns:
        Confirmation string if valid.
    Raises:
        ValueError -- If age or last name fail DMV business rules.
    """
    # Range Checking (age already type-checked upstream)
    if age < 16 or age > 120:
        raise ValueError("Age must be between 16 and 120 for a license renewal.")

    # Length Validation (last name already validated upstream, but kept
    # here to mirror the structure in input_validation.py explicitly)
    if len(last_name) < 2 or len(last_name) > 30:
        raise ValueError("Last name must be between 2 and 30 characters.")

    return (
        f"Renewal eligibility confirmed: Age={age}, Last_Name={last_name}."
    )


# Main Program Loop

def main() -> None:
    """
    Function -- main
        Entry point. Loads the common-password list once, then loops
        prompting the user for DMV applicant information and a proposed
        password until the user types 'e' to exit.

        Flow per iteration:
            1. Collect & validate: first name, last name, birth year,
               age, username.
            2. Collect & structurally validate password.
            3. Build personal-info context dict.
            4. Call password_policy.score_password() for strength analysis.
            5. Print formatted report.
    """
    print("\n" + DIVIDER)
    print("  DMV Account Password Strength Checker")
    print("  Frameworks: NIST SP 800-63B Rev.4 (2025) + OWASP (2021)")
    print(f"  Type '{EXIT_COMMAND}' at any prompt to exit.")
    print(DIVIDER + "\n")

    # Load common-password blocklist once (download or fall back)
    # password_policy handles the download/cache logic internally.
    common_pw_set = pp.load_common_passwords()
    print()

    while True:
        print(THIN)
        print("  New Applicant Entry")
        print(THIN)

        # Collect & validate personal information
        try:
            first_name = validate_name(prompt("First name"), "First name")
            last_name  = validate_name(prompt("Last name"),  "Last name")
            birth_year = validate_birth_year(prompt("Birth year (e.g., 1998)"))
            age        = validate_age(prompt("Age"))
            username   = validate_username(prompt("Username (3–20 chars, letters/digits/_)"))

        except (TypeError, ValueError) as err:
            print(f"\n  [Validation Error] {err}\n")
            continue  # restart the loop — all fields must be re-entered

        # Validate license renewal eligibility (from input_validation.py logic)
        try:
            _validate_license_renewal(age, last_name)
        except ValueError as err:
            print(f"\n  [DMV Eligibility Error] {err}\n")
            continue

        # Collect & structurally validate password
        try:
            password = validate_password(prompt("Proposed account password"))
        except (TypeError, ValueError) as err:
            print(f"\n  [Password Validation Error] {err}\n")
            continue

        # Build personal-info context for NIST §5.1.1 check
        context: dict[str, str] = {
            "first name":  first_name,
            "last name":   last_name,
            "birth year":  birth_year,
            "username":    username,
        }

        # Assess password strength via the imported module                  
        result = pp.score_password(password, common_pw_set, context)

        # Display the report                                                
        print_report(result)


if __name__ == "__main__":
    main()