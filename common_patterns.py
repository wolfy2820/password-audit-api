"""
common_patterns.py — 500+ common password patterns, keyboard walks, and base words.

Used by the auditor engine to detect weak passwords through pattern matching,
leet-speak reversal, and dictionary comparison.
"""

# ── Keyboard walks (QWERTY, rows, diagonals, numpad) ─────────────────────────
KEYBOARD_WALKS = [
    "qwerty", "qwertyu", "qwertyui", "qwertyuiop",
    "asdfgh", "asdfghjk", "asdfghjkl",
    "zxcvbn", "zxcvbnm",
    "qazwsx", "qazwsxedc", "qazwsxedcrfv",
    "wsxedc", "edcrfv", "rfvtgb", "tgbyhn", "yhnujm",
    "zaq12wsx", "1qaz2wsx", "1qaz2wsx3edc",
    "qwe123", "asd123", "zxc123",
    "1q2w3e", "1q2w3e4r", "1q2w3e4r5t",
    "2wsx3edc", "3edc4rfv",
    "poiuyt", "poiuytre", "poiuytrewq",
    "lkjhgf", "lkjhgfds", "lkjhgfdsa",
    "mnbvcx", "mnbvcxz",
    "pl,mko", "okm,pl",
    "qwertz", "qwertzy", "qwertzui",       # German layout
    "azerty", "azertyui", "azertyuiop",     # French layout
    "!@#$%^", "!@#$%^&*", "!@#$%^&*()",
    "1qaz", "2wsx", "3edc", "4rfv", "5tgb", "6yhn", "7ujm",
    "zaq1", "xsw2", "cde3", "vfr4", "bgt5", "nhy6", "mju7",
    "qaz", "wsx", "edc", "rfv", "tgb", "yhn", "ujm",
    # Numpad patterns
    "123456789", "147258369", "159357", "159753",
    "789456123", "741852963", "369258147",
    "147852", "258369", "321654", "654321",
    "14789", "25836", "36987", "74123", "85246", "96321",
    "159", "357", "753", "951",
    # Diagonal numpad
    "1594", "3572", "7538", "9516",
]

# ── Sequential patterns ──────────────────────────────────────────────────────
SEQUENTIAL_PATTERNS = [
    "abc", "abcd", "abcde", "abcdef", "abcdefg", "abcdefgh",
    "abcdefghij", "abcdefghijklmnop", "abcdefghijklmnopqrstuvwxyz",
    "cba", "dcba", "edcba", "fedcba", "gfedcba", "hgfedcba",
    "123", "1234", "12345", "123456", "1234567", "12345678",
    "123456789", "1234567890", "12345678910",
    "321", "4321", "54321", "654321", "7654321", "87654321",
    "987654321", "0987654321",
    "012", "0123", "01234", "012345", "0123456", "01234567",
    "246", "2468", "13579", "97531", "86420",
    "111", "222", "333", "444", "555", "666", "777", "888", "999", "000",
    "1111", "2222", "3333", "4444", "5555", "6666", "7777", "8888", "9999", "0000",
    "aaa", "bbb", "ccc", "ddd", "eee", "fff", "ggg", "hhh",
    "iii", "jjj", "kkk", "lll", "mmm", "nnn", "ooo", "ppp",
    "qqq", "rrr", "sss", "ttt", "uuu", "vvv", "www", "xxx", "yyy", "zzz",
    "aaaa", "bbbb", "cccc", "dddd",
]

# ── Common base words (top passwords, names, sports, animals, etc.) ──────────
COMMON_BASE_WORDS = [
    # Top passwords from breach databases
    "password", "passwd", "pass", "letmein", "welcome", "admin", "administrator",
    "login", "master", "access", "hello", "monkey", "dragon", "shadow",
    "sunshine", "princess", "football", "baseball", "soccer", "hockey",
    "basketball", "ranger", "batman", "superman", "spider", "pokemon",
    "starwars", "trustno", "whatever", "freedom", "nothing", "private",
    "secret", "charlie", "thomas", "george", "michael", "robert", "daniel",
    "jessica", "jennifer", "ashley", "amanda", "nicole", "stephanie",
    "michelle", "melissa", "elizabeth", "heather", "andrew", "joshua",
    "william", "james", "john", "david", "richard", "joseph", "charles",
    "christopher", "matthew", "anthony", "donald", "steven", "mark", "paul",
    "kevin", "jason", "brian", "gary", "timothy", "ronald", "edward",
    "patrick", "frank", "raymond", "jack", "dennis", "jerry", "tyler",
    "aaron", "nathan", "henry", "peter", "samuel", "nicholas", "benjamin",

    # Common words used in passwords
    "love", "baby", "angel", "heart", "sexy", "hottie", "lover", "babe",
    "honey", "sugar", "sweet", "beautiful", "handsome", "lovely", "cutie",
    "iloveyou", "iloveu", "loveyou", "loveu",
    "killer", "death", "murder", "blood", "demon", "devil", "evil",
    "dark", "black", "night", "fire", "flame", "burn", "hell",
    "cool", "awesome", "great", "best", "super", "power", "strong",
    "magic", "wizard", "witch", "ninja", "pirate", "knight", "warrior",
    "king", "queen", "prince", "lord", "god", "goddess", "legend",

    # Animals
    "tiger", "lion", "bear", "wolf", "eagle", "hawk", "falcon",
    "panther", "jaguar", "leopard", "cheetah", "cobra", "viper",
    "shark", "dolphin", "whale", "horse", "stallion", "mustang",
    "puppy", "kitten", "bunny", "panda", "penguin", "phoenix",

    # Sports teams and terms
    "yankees", "lakers", "cowboys", "eagles", "patriots", "steelers",
    "giants", "bulls", "celtics", "packers", "broncos", "raiders",
    "chiefs", "niners", "thunder", "warriors", "rockets", "spurs",
    "champion", "winner", "victory", "goat", "mvp", "allstar",

    # Tech / internet
    "google", "facebook", "youtube", "twitter", "instagram", "tiktok",
    "computer", "internet", "email", "gamer", "gaming", "player",
    "hacker", "cyber", "digital", "binary", "matrix", "system",
    "server", "network", "database", "root", "linux", "windows",
    "apple", "android", "chrome", "firefox", "python", "java",

    # Music / entertainment
    "music", "guitar", "piano", "drums", "rock", "metal", "punk",
    "blues", "jazz", "hiphop", "eminem", "tupac", "metallica",
    "nirvana", "acdc", "slayer", "maiden", "sabbath", "zeppelin",
    "beatles", "floyd", "hendrix", "marley", "elvis", "bowie",
    "movie", "cinema", "film", "series", "anime", "manga",
    "naruto", "goku", "sasuke", "ichigo", "luffy", "onepiece",

    # Food / drink
    "coffee", "pizza", "taco", "burger", "pasta", "sushi",
    "chocolate", "cookie", "candy", "cake", "cheese", "bacon",
    "beer", "vodka", "whiskey", "wine", "tequila", "rum",

    # Colors
    "red", "blue", "green", "yellow", "purple", "orange",
    "silver", "golden", "white", "crimson", "scarlet", "azure",

    # Months / seasons
    "january", "february", "march", "april", "may", "june",
    "july", "august", "september", "october", "november", "december",
    "spring", "summer", "autumn", "winter",

    # Profanity and vulgar (common in passwords)
    "fuck", "shit", "damn", "ass", "bitch", "dick", "pussy",
    "cock", "balls", "tits", "boobs", "penis", "vagina",
    "fuckyou", "fuckoff", "bullshit", "asshole", "bastard",

    # Cars
    "mustang", "corvette", "camaro", "ferrari", "porsche", "lambo",
    "lamborghini", "mercedes", "bmw", "audi", "tesla", "toyota",
    "honda", "nissan", "subaru", "dodge", "chevy", "ford",

    # Misc common
    "trustno1", "qwerty", "abc123", "monkey123", "dragon123",
    "master123", "pass123", "test123", "hello123", "admin123",
    "root123", "user123", "guest123", "temp123", "default",
    "changeme", "passw0rd", "p@ssword", "p@ssw0rd", "pa55word",
    "pa55w0rd", "password1", "password12", "password123",
    "letmein1", "welcome1", "admin1", "login1", "access1",
    "qwerty123", "asdf1234", "zxcv1234", "1q2w3e4r",
    "open", "test", "temp", "guest", "demo", "trial",
    "sample", "example", "public", "share", "common",
    "simple", "easy", "basic", "standard", "normal",
    "lucky", "happy", "smile", "laugh", "dream",
    "star", "moon", "sun", "sky", "cloud", "ocean",
    "river", "mountain", "forest", "garden", "flower",
    "rose", "lily", "daisy", "violet", "jasmine",
    "diamond", "ruby", "emerald", "sapphire", "crystal",
    "gold", "silver", "bronze", "platinum", "titanium",
    "storm", "thunder", "lightning", "tornado", "hurricane",
    "blaze", "inferno", "frost", "ice", "snow",
    "ghost", "phantom", "spirit", "soul", "reaper",
    "hunter", "sniper", "soldier", "captain", "general",
    "alpha", "omega", "delta", "sigma", "gamma",
    "zeus", "thor", "odin", "apollo", "athena",
    "hercules", "achilles", "sparta", "titan", "olympus",
    "matrix", "neo", "morpheus", "trinity", "oracle",
    "gandalf", "frodo", "aragorn", "legolas", "sauron",
    "vader", "skywalker", "jedi", "force", "yoda",
    "bond", "james", "bourne", "rambo", "rocky",
    "joker", "harley", "gotham", "avenger", "thanos",
    "groot", "rocket", "ironman", "hulk", "widow",
    "deadpool", "wolverine", "magneto", "cyclops", "storm",
    "sonic", "mario", "luigi", "zelda", "link",
    "pikachu", "charizard", "mewtwo", "eevee", "snorlax",
    "minecraft", "fortnite", "roblox", "valorant", "overwatch",
    "counter", "strike", "battlefield", "callofduty", "warzone",
    "league", "legends", "dota", "worldofwarcraft", "diablo",
    "doom", "halo", "gears", "uncharted", "lastofus",
    "america", "canada", "england", "france", "germany",
    "italy", "spain", "japan", "china", "india",
    "russia", "brazil", "mexico", "australia", "korea",
]

# ── Leet-speak substitution map (bidirectional) ─────────────────────────────
LEET_MAP = {
    "@": "a", "4": "a", "^": "a",
    "8": "b",
    "(": "c", "{": "c", "<": "c",
    "|)": "d",
    "3": "e",
    "ph": "f",
    "6": "g", "9": "g",
    "#": "h",
    "1": "i", "!": "i", "|": "i",
    "7": "j",
    "|<": "k",
    "|_": "l",
    "0": "o",
    "5": "s", "$": "s",
    "+": "t", "7": "t",
    "v": "u",
    "\\/": "v",
    "2": "z",
}

# Single-char leet map for fast reversal
LEET_SINGLE = {
    "@": "a", "4": "a",
    "8": "b",
    "3": "e",
    "6": "g",
    "#": "h",
    "1": "i", "!": "i",
    "0": "o",
    "5": "s", "$": "s",
    "+": "t",
    "2": "z",
    "7": "t",
    "9": "g",
}

# ── Date-related patterns ────────────────────────────────────────────────────
DATE_PREFIXES = [
    "19", "20",
]

COMMON_YEARS = [str(y) for y in range(1940, 2027)]

COMMON_MMDD = [
    "0101", "0114", "0202", "0214", "0303", "0317", "0401", "0415",
    "0501", "0504", "0601", "0614", "0704", "0801", "0815",
    "0901", "0911", "1001", "1031", "1101", "1111", "1225", "1231",
    "1200", "0100", "0200", "0300", "0400", "0500", "0600",
    "0700", "0800", "0900", "1000", "1100",
]

# ── Suffixes commonly appended to base passwords ────────────────────────────
COMMON_SUFFIXES = [
    "!", "!!", "!!!", "1", "12", "123", "1234", "12345", "123456",
    "1!", "12!", "123!", "1234!", "69", "69!", "666", "777", "007",
    "01", "02", "03", "04", "05", "06", "07", "08", "09", "10",
    "11", "13", "14", "15", "16", "17", "18", "19", "20", "21",
    "22", "23", "24", "25", "99", "00", "#1", "@1", "$1",
    "2020", "2021", "2022", "2023", "2024", "2025", "2026",
]

# ── All patterns combined for quick membership testing ───────────────────────
ALL_PATTERNS: set[str] = set()
ALL_PATTERNS.update(p.lower() for p in KEYBOARD_WALKS)
ALL_PATTERNS.update(p.lower() for p in SEQUENTIAL_PATTERNS)
ALL_PATTERNS.update(w.lower() for w in COMMON_BASE_WORDS)

# Frozen set for O(1) lookups
PATTERN_SET: frozenset[str] = frozenset(ALL_PATTERNS)
BASE_WORD_SET: frozenset[str] = frozenset(w.lower() for w in COMMON_BASE_WORDS)
KEYBOARD_WALK_SET: frozenset[str] = frozenset(p.lower() for p in KEYBOARD_WALKS)
YEAR_SET: frozenset[str] = frozenset(COMMON_YEARS)
