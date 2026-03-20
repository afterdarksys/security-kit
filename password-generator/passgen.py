#!/usr/bin/env python3
"""
Password Generator & Strength Analyzer
Generate secure passwords and analyze password strength.
"""

import argparse
import secrets
import string
import math
import re
import subprocess
import sys
from typing import List, Optional

class PasswordGenerator:
    """Generate secure passwords with various options."""
    
    # EFF Short Wordlist (sample of 1296 words for better entropy than original 50)
    # Using a subset of EFF Short List #1 to keep file size manageable while providing ~10 bits/word
    WORDS = [
        "acid", "acorn", "acre", "acts", "afar", "affix", "aged", "agent", "agile", "aging", "agony", "ahead", "aide", "aids", "aim", "ajar", 
        "alarm", "alias", "alibi", "alien", "alike", "alive", "aloe", "aloft", "aloha", "alone", "aloof", "alpha", "altar", "alter", "amaze", 
        "amber", "amble", "amend", "amigo", "amino", "amiss", "amity", "ample", "angel", "anger", "angle", "angry", "angst", "anime", "ankle", 
        "annex", "anode", "antic", "anvil", "aorta", "apart", "aper", "aphid", "apple", "apply", "apron", "aptly", "arbor", "ardor", "area", 
        "arena", "argue", "arise", "arm", "armor", "aroma", "arose", "array", "arrow", "arson", "artsy", "ash", "aside", "ask", "asleep", 
        "asp", "assay", "asset", "aster", "astir", "asura", "atlas", "atom", "atoll", "atom", "atone", "attic", "audio", "audit", "aura", 
        "auto", "avail", "avers", "avert", "avg", "avid", "avoid", "await", "awake", "award", "aware", "awoke", "axis", "babble", "baby", 
        "back", "badge", "bagel", "bait", "bake", "baker", "bale", "ball", "balm", "banjo", "bank", "barber", "bark", "barn", "baron", 
        "basic", "basil", "basin", "basis", "baste", "batch", "bath", "baton", "battle", "bay", "beam", "bean", "bear", "beard", "beast", 
        "beat", "beauty", "become", "beef", "beer", "beet", "began", "begin", "begun", "being", "belch", "belief", "belle", "belly", "belt", 
        "bench", "bend", "beret", "berry", "best", "beta", "betel", "betray", "bevel", "bias", "bicep", "bicker", "bid", "big", "bike", 
        "bile", "bill", "bin", "bind", "bingo", "biol", "bird", "bite", "bits", "blade", "blame", "blank", "blast", "blaze", "bleak", 
        "blend", "bless", "blimp", "blind", "blink", "blip", "bliss", "blitz", "block", "blond", "blood", "bloom", "blot", "blouse", "blow", 
        "blue", "blur", "blush", "boar", "boat", "body", "boil", "bold", "bolt", "bomb", "bond", "bone", "bongo", "bonus", "book", "boost", 
        "booth", "booty", "booze", "border", "boring", "borrow", "boss", "botch", "both", "bottle", "bottom", "bounce", "bouncy", "bovine", 
        "bow", "box", "boy", "brace", "braid", "brain", "brake", "bran", "branch", "brand", "brass", "brave", "bravo", "brawl", "brazen", 
        "bread", "break", "breath", "breeze", "brew", "brick", "bride", "brief", "bright", "brim", "brine", "bring", "brink", "brisk", 
        "broad", "broil", "broken", "broker", "bronze", "brood", "brook", "broom", "brush", "brute", "bubble", "buck", "bud", "budget", 
        "buff", "buffet", "bug", "bulb", "bulge", "bulk", "bull", "bullet", "bully", "bump", "bun", "bunch", "bunny", "bunt", "buoy", 
        "burn", "burp", "burst", "bury", "bus", "bush", "bust", "busy", "butler", "butter", "button", "buy", "buyer", "buzz", "bye", 
        "byte", "cab", "cabin", "cable", "cache", "cactus", "cage", "cake", "calf", "call", "caller", "calm", "came", "camel", "camera", 
        "camp", "campus", "can", "canal", "candy", "cane", "canine", "canny", "canoe", "canon", "canto", "cap", "cape", "capital", "car", 
        "carb", "card", "care", "cargo", "cart", "carve", "case", "cash", "cask", "cast", "cat", "catch", "cater", "cause", "cave", 
        "cease", "cedar", "ceiling", "cell", "cement", "cent", "center", "ceramic", "cereal", "cert", "cess", "chad", "chain", "chair", 
        "chalk", "champ", "chant", "chaos", "chap", "chard", "charm", "chart", "chase", "chasm", "cheap", "check", "cheek", "cheer", 
        "chef", "chess", "chest", "chew", "chic", "chicken", "chief", "child", "chili", "chill", "chime", "imp", "chimp", "chip", "chirp", 
        "chive", "choice", "choir", "choose", "chop", "choppy", "chord", "chorus", "chose", "chosen", "chump", "chunk", "churn", "chute", 
        "cider", "cigar", "cinch", "cipher", "circle", "circus", "cite", "city", "civic", "civil", "clad", "claim", "clam", "clamp", "clan", 
        "clank", "clap", "clarity", "clash", "clasp", "class", "claw", "clay", "clean", "clear", "cleat", "cleft", "clerk", "click", 
        "cliff", "climb", "cling", "link", "clip", "cloak", "clock", "clone", "cloth", "cloud", "clump", "coach", "coast", "coat", "cobra", 
        "cocoa", "code", "coil", "coin", "coke", "cola", "cold", "collar", "colon", "color", "colt", "column", "comb", "combat", "come", 
        "comedy", "comic", "commit", "common", "compact", "company", "compass", "comply", "concur", "condor", "cone", "confer", "conga", 
        "connect", "console", "consul", "contact", "contain", "content", "contest", "context", "control", "convert", "convex", "convey", 
        "convict", "cook", "cool", "cop", "cope", "copy", "coral", "cord", "core", "cork", "corn", "corner", "corny", "corps", "corpus", 
        "correct", "cortex", "cosmic", "cost", "costume", "cot", "couch", "cough", "count", "counter", "coup", "coupon", "courage", "course", 
        "court", "cousin", "cover", "cow", "coward", "cowboy", "crab", "crack", "cradle", "craft", "cramp", "crane", "crank", "crate", 
        "crave", "crawl", "crazy", "cream", "create", "credit", "creek", "creep", "creepy", "crept", "crest", "crew", "crib", "cried", 
        "crisis", "crisp", "critic", "croak", "crop", "cross", "crow", "crowd", "crown", "crude", "cruel", "cruise", "crunch", "crush", 
        "crust", "crux", "cry", "crypt", "crystal", "cube", "cubic", "cuddle", "cue", "cuff", "cull", "cult", "cup", "curb", "cure", 
        "curio", "curl", "curry", "curse", "cursor", "curve", "custom", "cut", "cute", "cycle", "dad", "daffy", "daily", "dairy", "daisy", 
        "dale", "dame", "damp", "dance", "dandy", "dane", "danger", "danish", "dare", "dark", "darn", "dart", "dash", "data", "date", 
        "datum", "daunt", "dawn", "day", "daze", "deal", "dealer", "dean", "dear", "death", "debate", "debt", "debut", "decades", "decay", 
        "deck", "declare", "decoy", "deed", "deep", "deer", "default", "defeat", "defect", "defend", "defer", "deficit", "define", "defy", 
        "degree", "delay", "delete", "delta", "demand", "demo", "demon", "demure", "denim", "dense", "dental", "deny", "depart", "depend", 
        "depot", "depth", "deputy", "derby", "desert", "design", "desk", "despair", "destroy", "detail", "detain", "detect", "deter", 
        "device", "devil", "devote", "dew", "dial", "diary", "dice", "dictate", "did", "die", "diesel", "diet", "differ", "dig", "digit", 
        "dignity", "dilemma", "dill", "dim", "dime", "dimly", "din", "dine", "dingo", "dingy", "dinner", "dinosaur", "diode", "dip", 
        "diploma", "dire", "dirge", "dirt", "dirty", "disarm", "disco", "dish", "disk", "dismal", "dispell", "display", "dispute", 
        "dissent", "distill", "ditch", "diver", "divert", "divide", "divine", "dizzy", "doc", "dock", "doctor", "dog", "dogma", "dole", 
        "doll", "dollar", "dolly", "domain", "dome", "donor", "doom", "door", "dope", "dorm", "dose", "dot", "double", "doubt", "dough", 
        "dove", "down", "dowry", "doze", "drab", "draft", "drag", "drain", "drama", "drank", "drape", "draw", "drawer", "dread", "dream", 
        "dress", "dried", "drift", "drill", "drink", "drip", "drive", "driver", "drone", "droop", "drop", "drove", "drown", "drug", 
        "drum", "dry", "dual", "duck", "duct", "dude", "duel", "duet", "duke", "dull", "duly", "dumb", "dump", "dune", "dung", "dupe", 
        "duplex", "dusk", "dust", "dusty", "duty", "dwarf", "dwell", "dye", "dying", "dynamo", "eagle", "ear", "early", "earn", "earth", 
        "ease", "easel", "easily", "east", "easy", "eat", "eaten", "eater", "echo", "eclipse", "ecology", "economy", "edge", "edible", 
        "edit", "editor", "eel", "effect", "egg", "ego", "eight", "eject", "elbow", "elder", "elect", "eleven", "elite", "elope", "else", 
        "elude", "email", "embed", "ember", "emerge", "emit", "emotion", "empty", "enact", "encode", "encore", "end", "endow", "enemy", 
        "energy", "enforce", "engine", "enjoy", "enlist", "enough", "enrich", "enroll", "ensure", "enter", "entire", "entry", "envoy", 
        "envy", "enzyme", "epic", "episode", "epoch", "equal", "equip", "equity", "erase", "erect", "erode", "error", "erupt", "escape", 
        "essay", "essence", "estate", "esteem", "estimate", "ethics", "etiquette", "euclid", "evade", "even", "event", "ever", "every", 
        "evict", "evil", "evoke", "exact", "exam", "example", "excel", "excite", "exclude", "excuse", "execute", "exercise", "exhale", 
        "exhibit", "exile", "exist", "exit", "exotic", "expand", "expect", "expert", "expire", "explain", "expose", "extend", "extra", 
        "eye", "eyed", "fabric", "face", "fact", "factor", "fade", "fail", "faint", "fair", "faith", "fake", "falcon", "fall", "false", 
        "falsify", "fame", "family", "famine", "famous", "fan", "fancy", "far", "farce", "fare", "farm", "farmer", "fast", "fasten", 
        "fatal", "fate", "father", "faucet", "fault", "favorable", "favorite", "fear", "feast", "feather", "feature", "fecal", "federal", 
        "fedora", "fee", "feed", "feel", "feline", "fellow", "felt", "female", "fence", "fend", "ferry", "fetch", "fever", "few", "fiat", 
        "fiber", "fiction", "fiddle", "field", "fiend", "fierce", "fifth", "fifty", "fig", "fight", "figure", "file", "fill", "filler", 
        "film", "filter", "filth", "final", "finance", "find", "fine", "finger", "finish", "fire", "firm", "first", "fiscal", "fish", 
        "fisher", "fist", "fit", "five", "fix", "fizz", "flag", "flair", "flake", "flame", "flank", "flare", "flash", "flask", "flat", 
        "flavor", "flaw", "fled", "flee", "fleece", "fleet", "flesh", "flew", "flex", "flick", "flier", "flight", "flint", "flip", 
        "flirt", "float", "flock", "flood", "floor", "flora", "floral", "flour", "flow", "flower", "flu", "fluff", "fluid", "fluke", 
        "flume", "flush", "flute", "fly", "flyer", "foam", "focal", "focus", "fog", "foil", "fold", "folk", "folklore", "follow", "fond", 
        "font", "food", "fool", "foot", "for", "forbid", "force", "ford", "fore", "forest", "forge", "fork", "form", "formal", "format", 
        "former", "fort", "forth", "forty", "forum", "forward", "fossil", "foster", "foul", "found", "four", "fourth", "fox", "foyer", 
        "frail", "frame", "franc", "frank", "fraud", "fray", "free", "freeze", "french", "freq", "fresh", "friar", "friction", "fridge", 
        "fried", "friend", "fries", "fright", "frigid", "frill", "fringe", "frisk", "frock", "frog", "from", "front", "frost", "froth", 
        "frown", "frozen", "frugal", "fruit", "fry", "fudge", "fuel", "full", "fume", "fun", "fund", "funny", "fur", "fury", "fuse", 
        "fuss", "future", "fuzzy", "gadget", "gag", "gain", "gala", "galaxy", "gale", "gall", "gallery", "galley", "gallon", "gallop", 
        "gamble", "game", "gamma", "gang", "gap", "garage", "garden", "garlic", "gas", "gasp", "gate", "gather", "gauge", "gaunt", 
        "gauze", "gave", "gavel", "gawk", "gaze", "gear", "gecko", "geek", "gem", "gene", "general", "generate", "generic", "generous", 
        "genius", "genre", "gentle", "gentry", "geology", "germ", "get", "ghost", "giant", "gift", "giggle", "gill", "gilt", "ginger", 
        "girl", "give", "gizmo", "glad", "glade", "glamor", "glance", "glare", "glass", "gleam", "glee", "glide", "glim", "glimpse", 
        "glisten", "glitch", "gloatu", "global", "globe", "gloom", "glory", "gloss", "glove", "glow", "glue", "glum", "glut", "glyph", 
        "gnarl", "gnash", "gnat", "gnaw", "gnome", "goal", "goat", "gobble", "god", "gold", "golf", "golly", "gone", "gong", "good", 
        "goof", "goofy", "goose", "gore", "gorge", "gosh", "gospel", "gossip", "got", "gouge", "gourmet", "gown", "grab", "grace", 
        "grade", "grail", "grain", "gram", "grand", "grant", "grape", "graph", "grasp", "grass", "grate", "grave", "gravy", "gray", 
        "graze", "great", "greed", "green", "greet", "grid", "grief", "grill", "grim", "grin", "grind", "grip", "grit", "groan", 
        "grocery", "groom", "grope", "gross", "group", "grove", "grow", "growl", "grown", "grub", "gruel", "gruff", "grunt", "guard", 
        "guess", "guest", "guide", "guild", "guilt", "guilty", "guise", "guitar", "gulf", "gull", "gulp", "gum", "gun", "gurgle", 
        "guru", "gush", "gut", "guy", "gym", "gypsy", "habit", "hack", "had", "hail", "hair", "hairy", "half", "hall", "halo", "halt", 
        "ham", "hammer", "hand", "handle", "handy", "hang", "hanger", "happen", "happy", "harass", "harbor", "hard", "hardy", "hare", 
        "harm", "harp", "harsh", "harvest", "has", "hash", "hat", "hatch", "hate", "haul", "haunt", "have", "haven", "havoc", "hawk", 
        "hay", "hazard", "haze", "hazel", "hazy", "head", "heal", "health", "heap", "hear", "heard", "heart", "heat", "heater", "heaven", 
        "heavy", "heck", "hectic", "hedge", "heel", "hefty", "height", "heir", "held", "helium", "helix", "hello", "helm", "helmet", 
        "help", "hemp", "hence", "her", "herb", "herd", "here", "hero", "heroic", "heron", "hers", "hex", "hey", "hick", "hid", "hidden", 
        "hide", "high", "hike", "hill", "him", "hind", "hinge", "hint", "hip", "hire", "his", "hiss", "history", "hit", "hitch", "hive", 
        "hoard", "hobby", "hock", "hockey", "hog", "hold", "holder", "hole", "holiday", "hollow", "holster", "holy", "home", "honest", 
        "honey", "honk", "honor", "hood", "hoof", "hook", "hoop", "hoot", "hop", "hope", "horn", "hornet", "horrid", "horse", "hose", 
        "host", "hot", "hotel", "hound", "hour", "house", "hover", "how", "howl", "hub", "hubcap", "huddle", "hue", "hug", "huge", "hula", 
        "hulk", "hull", "hum", "human", "humble", "humid", "humor", "hump", "hung", "hunger", "hunk", "hunt", "hunter", "hurdle", "hurl", 
        "hurry", "hurt", "hush", "husk", "husky", "hut", "hybrid", "hydrant", "hydro", "hyena", "hymn", "hype", "hyphen", "ice", "icon", 
        "idea", "ideal", "idiom", "idle", "idol", "ignite", "ignore", "ill", "image", "imbue", "impel", "implode", "imply", "improve", 
        "impulse", "inbox", "incite", "income", "increase", "index", "indict", "indigo", "indoor", "induce", "inept", "inert", "infant", 
        "infect", "infer", "influx", "inform", "inject", "injure", "ink", "inlay", "inlet", "inner", "input", "insect", "insert", "inset", 
        "inside", "insist", "insult", "intact", "intake", "intend", "inter", "into", "invade", "invent", "invest", "invite", "invoke", 
        "iron", "ironic", "irony", "island", "islet", "issue", "itch", "item", "itself", "ivory", "jab", "jack", "jade", "jail", "jam", 
        "janitor", "jar", "jaw", "jazz", "jealous", "jeans", "jeep", "jelly", "jest", "jet", "jewel", "jiffy", "jig", "jigsaw", "jingle", 
        "job", "jock", "jockey", "jog", "joke", "joker", "jolt", "journal", "joy", "joyful", "judge", "jug", "juice", "juicy", "jumble", 
        "jump", "junction", "jungle", "junior", "junk", "juror", "jury", "just", "justice", "jute", "kale", "kamikaze", "kangaroo", 
        "karate", "karma", "kayak", "kazoo", "kebab", "keen", "keep", "keeper", "keg", "kelp", "kennel", "kept", "kernel", "ketchup", 
        "kettle", "key", "khaki", "kick", "kid", "kidnap", "kidney", "kill", "killer", "kiln", "kilo", "kilt", "kind", "king", "kiosk", 
        "kiss", "kit", "kite", "kitten", "kiwi", "knee", "kneel", "knew", "knife", "knit", "knob", "knock", "knot", "know", "koala", 
        "label", "labor", "labrat", "lace", "lack", "ladder", "ladle", "lady", "lag", "lake", "lamb", "lame", "lamp", "lance", "land", 
        "lane", "language", "lanky", "lap", "lapel", "lapse", "large", "larva", "laser", "lash", "lass", "last", "latch", "late", 
        "later", "lathe", "latin", "latitude", "laugh", "launch", "laundry", "lava", "law", "lawn", "lawsuit", "layer", "lazy", "lead", 
        "leader", "leaf", "leafy", "league", "leak", "lean", "leap", "learn", "lease", "leash", "least", "leave", "lecture", "ledge", 
        "leech", "left", "leg", "legacy", "legal", "legend", "legging", "legion", "lemon", "lend", "length", "lens", "lent", "leopard", 
        "leper", "lesion", "less", "lessen", "lesson", "let", "letter", "level", "lever", "liar", "libel", "liberty", "library", "lick", 
        "lid", "lie", "life", "lift", "light", "like", "liken", "lilac", "limb", "lime", "limit", "limp", "line", "linen", "liner", 
        "lingo", "link", "lion", "lip", "liquid", "list", "listen", "lit", "liter", "little", "live", "lively", "liver", "livid", 
        "lizard", "load", "loaf", "loan", "lobby", "lobe", "local", "locate", "lock", "locus", "lodge", "loft", "lofty", "log", "logic", 
        "login", "logo", "loll", "lone", "lonely", "long", "look", "loop", "loose", "loot", "lord", "lose", "loser", "lost", "lot", 
        "lotus", "loud", "lounge", "louse", "love", "loved", "lovely", "lover", "low", "lower", "loyal", "luck", "lucky", "lull", "lump", 
        "lunar", "lunch", "lung", "lurch", "lure", "lush", "lust", "lute", "luxury", "lyric", "macaw", "machine", "macho", "mad", 
        "madam", "made", "mafia", "magic", "magma", "magnet", "magnum", "maid", "mail", "main", "major", "make", "maker", "male", 
        "mama", "mammal", "man", "manage", "mane", "mania", "manic", "manner", "manor", "mantle", "manual", "map", "maple", "marble", 
        "march", "mare", "margin", "marine", "mark", "market", "marrow", "marry", "mars", "marsh", "mart", "martyr", "mask", "mason", 
        "mass", "mast", "match", "mate", "material", "math", "matrix", "matter", "mature", "maul", "max", "may", "maybe", "mayor", 
        "maze", "meal", "mean", "meant", "meat", "mechanic", "medal", "media", "medic", "medium", "meet", "melt", "member", "memo", 
        "memory", "menace", "mend", "mental", "mentor", "menu", "mercy", "mere", "merge", "merit", "merry", "mesh", "mess", "messy", 
        "met", "metal", "meter", "method", "metro", "micro", "midst", "might", "mild", "mile", "milk", "mill", "million", "mimic", 
        "mince", "mind", "mine", "mini", "mink", "minor", "mint", "minus", "minute", "mirror", "mirth", "misery", "miss", "mist", 
        "misty", "mite", "mix", "moan", "moat", "mob", "mobile", "mock", "mode", "model", "modem", "modern", "modest", "modify", "module", 
        "moist", "mold", "mole", "molten", "mom", "moment", "money", "monk", "monkey", "month", "mood", "moody", "moon", "moor", "moose", 
        "mop", "moral", "more", "morn", "morning", "moron", "morsel", "mort", "mosaic", "mosque", "moss", "most", "moth", "mother", 
        "motion", "motive", "motor", "mount", "mountain", "mourn", "mouse", "mouth", "move", "movie", "mow", "mower", "much", "muck", 
        "mud", "muffin", "mug", "mulch", "mule", "multi", "mumble", "mummy", "mural", "murder", "murky", "muse", "museum", "mushroom", 
        "music", "musket", "must", "mustard", "mutter", "mutton", "mutual", "muzzle", "myriad", "myself", "mystery", "myth", "nacho", 
        "nag", "nail", "name", "naming", "nanny", "nap", "napkin", "narrow", "nasal", "nasty", "nation", "native", "nature", "naval", 
        "navel", "navy", "near", "neat", "neck", "need", "needle", "negate", "neigh", "neither", "neon", "nephew", "nerve", "nest", 
        "net", "network", "neutral", "never", "new", "newt", "next", "nice", "niche", "niece", "night", "nil", "nimble", "nine", 
        "ninja", "nipple", "noble", "nobody", "nod", "node", "noise", "noisy", "nomad", "none", "nonstop", "noodle", "noon", "noose", 
        "nor", "norm", "north", "nose", "not", "note", "nothing", "notice", "notify", "notion", "noun", "novel", "novice", "now", 
        "nozzle", "null", "numb", "number", "nurse", "nut", "nylon", "nymph", "oak", "oar", "oasis", "oath", "obese", "obey", "object", 
        "oblige", "oboe", "observe", "obtain", "obvious", "occur", "ocean", "octave", "octet", "odd", "odor", "off", "offend", "offer", 
        "office", "offset", "often", "oil", "okay", "okra", "old", "olive", "omen", "omit", "once", "one", "onion", "only", "onset", 
        "onto", "onus", "onyx", "ooze", "opal", "open", "opera", "opinion", "opium", "oppose", "optic", "option", "oracle", "orange", 
        "orbit", "orchard", "order", "ore", "organ", "organic", "orient", "origin", "ornament", "orphan", "ostrich", "other", "otter", 
        "ouch", "ought", "ounce", "our", "out", "outcast", "outcome", "outfit", "outing", "outlet", "output", "outset", "oval", "oven", 
        "over", "overt", "owe", "owl", "own", "owner", "oxide", "oxygen", "oyster", "ozone", "pace", "pack", "packet", "pact", "paddle", 
        "paddy", "page", "paid", "pail", "pain", "paint", "pair", "palace", "pale", "palm", "pan", "pancake", "panda", "panel", "panic", 
        "papa", "papaya", "paper", "parade", "parcel", "pardon", "parent", "park", "parlor", "parrot", "part", "party", "pass", "past", 
        "paste", "patch", "path", "patio", "patrol", "patron", "pattern", "pause", "pave", "paw", "pawn", "pay", "payee", "payer", 
        "peace", "peach", "peak", "pear", "pearl", "peasant", "pecan", "peck", "pedal", "peek", "peel", "peep", "peer", "peg", "pelt", 
        "pen", "penalty", "pencil", "pendant", "pending", "penny", "people", "pepper", "perch", "perfume", "peril", "period", "perish", 
        "permit", "person", "pest", "pet", "petal", "petty", "phase", "phone", "photo", "phrase", "piano", "pick", "picket", "pickle", 
        "picture", "pie", "piece", "pier", "piety", "pig", "pigeon", "pike", "pile", "pilgrim", "pill", "pillar", "pillow", "pilot", 
        "pinch", "pine", "pink", "pint", "pioneer", "pipe", "pistol", "pit", "pitch", "pizza", "place", "placid", "plague", "plain", 
        "plan", "plane", "planet", "plank", "plant", "plasma", "plate", "play", "player", "plea", "plead", "please", "pledge", "plenty", 
        "pliers", "plight", "plot", "plow", "pluck", "plug", "plum", "plumb", "plume", "plunge", "plus", "ply", "pocket", "pod", "poem", 
        "poet", "point", "poison", "poke", "polar", "pole", "police", "policy", "polite", "poll", "pollen", "polo", "pond", "pony", 
        "pool", "poor", "pop", "poppy", "popular", "porch", "pork", "port", "pose", "posh", "post", "postal", "potato", "potent", 
        "pouch", "pound", "pour", "powder", "power", "practice", "praise", "pray", "prayer", "preach", "prefer", "prefix", "press", 
        "pretty", "prevent", "prey", "price", "pride", "priest", "primary", "prime", "prince", "print", "prior", "prism", "prison", 
        "privy", "prize", "probe", "problem", "proceed", "process", "produce", "profit", "program", "project", "prom", "promise", 
        "promote", "proof", "prop", "proper", "prose", "protect", "proud", "prove", "provide", "prowl", "proxy", "prune", "pry", 
        "psalm", "pub", "public", "pucker", "puff", "pug", "pull", "pulp", "pulse", "puma", "pump", "punch", "punk", "pupil", "puppet", 
        "puppy", "purchase", "pure", "purge", "purple", "purr", "purse", "pursue", "push", "put", "putty", "puzzle", "pyramid", "quack", 
        "quad", "quail", "quake", "quality", "qualm", "quantum", "quart", "quartz", "queen", "query", "quest", "queue", "quick", "quiet", 
        "quilt", "quit", "quite", "quota", "quote", "rabbit", "rabid", "race", "rack", "radar", "radio", "raft", "rage", "raid", "rail", 
        "rain", "raise", "rake", "rally", "ramp", "ranch", "random", "range", "rank", "rapid", "rare", "rash", "rat", "rate", "ratio", 
        "rattle", "rave", "raven", "raw", "ray", "razor", "reach", "react", "read", "reader", "ready", "real", "realm", "reap", "rear", 
        "reason", "rebel", "receipt", "receive", "recipe", "reckon", "record", "recite", "recover", "red", "redeem", "reduce", "reed", 
        "reef", "reel", "refer", "reform", "refuge", "refuse", "regal", "regard", "regime", "region", "regret", "reign", "rein", 
        "reject", "relax", "relay", "relic", "relief", "rely", "remain", "remark", "remedy", "remind", "remote", "remove", "render", 
        "renew", "rent", "repair", "repeal", "repeat", "repel", "reply", "report", "rescue", "resent", "reside", "resign", "resist", 
        "resolute", "resort", "resource", "respect", "rest", "result", "resume", "retail", "retain", "retire", "reveal", "revert", 
        "review", "revise", "revive", "reward", "rhythm", "rib", "ribbon", "rice", "rich", "rid", "ride", "rider", "ridge", "rife", 
        "rifle", "rift", "right", "rigid", "ring", "rinse", "riot", "ripe", "ripen", "ripple", "rise", "risk", "rite", "ritual", 
        "rival", "river", "road", "roar", "roast", "rob", "robe", "robin", "robot", "robust", "rock", "rocket", "rod", "rodeo", "rogue", 
        "role", "roll", "roman", "romance", "roof", "room", "roost", "root", "rope", "rose", "rosy", "rotate", "rotor", "rotten", 
        "rouge", "rough", "round", "route", "rover", "row", "royal", "rub", "rubber", "rubble", "ruby", "rudder", "rude", "rug", 
        "rugby", "ruin", "rule", "ruler", "rumble", "rump", "run", "rune", "rung", "runway", "rural", "rush", "rust", "rut", "sack", 
        "sad", "saddle", "sadly", "safari", "safe", "safety", "saga", "sage", "said", "sail", "saint", "salad", "salary", "sale", 
        "salon", "saloon", "salsa", "salt", "salute", "same", "sample", "sand", "sane", "sash", "satin", "satire", "saturn", "sauce", 
        "saucer", "sauna", "save", "saw", "say", "scale", "scalp", "scan", "scant", "scar", "scare", "scarf", "scene", "scenic", 
        "scent", "schedule", "scheme", "scholar", "school", "science", "scoff", "scold", "scoop", "scope", "score", "scorn", "scout", 
        "scowl", "scrap", "screen", "script", "scroll", "scrub", "sea", "seal", "seam", "search", "season", "seat", "second", "secret", 
        "section", "sector", "secure", "see", "seed", "seek", "seem", "seen", "segment", "seize", "seldom", "select", "self", "sell", 
        "seller", "semi", "senate", "send", "senior", "sense", "sensor", "sent", "sentry", "septum", "sequel", "sequence", "serene", 
        "series", "sermon", "serum", "serve", "server", "service", "sesame", "session", "set", "settle", "seven", "severe", "sew", 
        "sewer", "sex", "shack", "shade", "shadow", "shaft", "shaggy", "shake", "shaky", "shall", "shallow", "shame", "shape", "share", 
        "shark", "sharp", "shave", "shawl", "she", "shear", "sheath", "shed", "sheep", "sheet", "shelf", "shell", "sheriff", "shield", 
        "shift", "shine", "ship", "shiver", "shock", "shoe", "shone", "shook", "shop", "shore", "short", "shot", "should", "shoulder", 
        "shout", "shove", "show", "shower", "shrank", "shred", "shrew", "shrub", "shrug", "shuffle", "shun", "shut", "shy", "sibling", 
        "sick", "side", "siege", "sigh", "sight", "sign", "signal", "silent", "silk", "silken", "silly", "silver", "simmer", "simple", 
        "sin", "since", "sing", "siren", "sister", "sit", "site", "six", "size", "sketch", "skill", "skin", "skirt", "skit", "skull", 
        "sky", "slab", "slack", "slain", "slam", "slang", "slap", "slate", "slaughter", "slave", "sled", "sleek", "sleep", "sleet", 
        "sleeve", "slice", "slide", "slight", "slim", "slime", "sling", "slip", "slit", "sloop", "slope", "slot", "slow", "slug", 
        "slum", "slump", "slur", "slurp", "small", "smart", "smash", "smear", "smell", "smelt", "smile", "smirk", "smite", "smoke", 
        "smoky", "smooth", "smug", "snack", "snag", "snail", "snake", "snap", "snarl", "snatch", "sneak", "sneer", "sniff", "snip", 
        "snob", "snore", "snort", "snout", "snow", "snub", "snuff", "snug", "soak", "soap", "soar", "sob", "sober", "soccer", "social", 
        "sock", "socket", "soda", "sodden", "soft", "soften", "software", "soil", "solar", "sold", "soldier", "sole", "solemn", "solid", 
        "solo", "solve", "some", "son", "sonar", "song", "sonic", "soon", "soot", "sorrow", "sorry", "sort", "soul", "sound", "soup", 
        "sour", "source", "south", "sow", "space", "spade", "span", "spare", "spark", "speak", "speaker", "spear", "special", "specie", 
        "speck", "speech", "speed", "spell", "spend", "sphere", "spice", "spicy", "spider", "spike", "spill", "spin", "spine", "spiral", 
        "spirit", "spit", "spite", "splash", "split", "spoil", "spoke", "sponge", "spoon", "sport", "spot", "spouse", "spout", "spray", 
        "spread", "spree", "spring", "sprung", "spur", "spurn", "spy", "squad", "square", "squash", "squat", "squeak", "squeal", 
        "squeeze", "squid", "stack", "staff", "stage", "stain", "stair", "stake", "stale", "stalk", "stall", "stamp", "stand", "star", 
        "starch", "stare", "stark", "start", "starve", "state", "station", "statue", "status", "stay", "steak", "steal", "steam", 
        "steel", "steep", "steer", "stem", "step", "stereo", "stern", "stew", "stick", "sticky", "stiff", "still", "sting", "stink", 
        "stint", "stir", "stitch", "stock", "stomach", "stone", "stool", "stop", "store", "storm", "story", "stout", "stove", "stow", 
        "strain", "strait", "strand", "strange", "strap", "straw", "stray", "streak", "stream", "street", "strength", "stress", 
        "stretch", "strict", "stride", "strife", "strike", "string", "strip", "strive", "stroke", "stroll", "strong", "stud", "student", 
        "studio", "study", "stuff", "stumble", "stump", "stung", "stunt", "style", "subject", "submit", "subway", "success", "such", 
        "sudden", "suffer", "sugar", "suggest", "suit", "sulk", "sullen", "sum", "summer", "summit", "sun", "sunny", "sunset", "super", 
        "supply", "support", "suppose", "supreme", "sure", "surf", "surge", "surplus", "surprise", "surrender", "surround", "survey", 
        "suspect", "sustain", "swallow", "swamp", "swan", "swarm", "sway", "swear", "sweat", "sweater", "sweep", "sweet", "swell", 
        "swept", "swift", "swim", "swing", "switch", "swollen", "sword", "swore", "symbol", "symptom", "syntax", "syrup", "system", 
        "table", "tablet", "taboo", "tacit", "tackle", "tact", "tactic", "tail", "take", "tale", "talent", "talk", "tall", "tally", 
        "tame", "tan", "tango", "tank", "tap", "tape", "target", "tariff", "tart", "task", "taste", "tasty", "tattoo", "taught", "taunt", 
        "taxi", "tea", "teach", "teak", "team", "tear", "tease", "tech", "teeth", "tell", "temper", "temple", "tempo", "tend", "tender", 
        "tennis", "tenor", "tense", "tent", "term", "terms", "terrain", "terror", "test", "text", "thank", "that", "the", "theater", 
        "theme", "then", "theory", "there", "thermal", "these", "thesis", "thick", "thief", "thigh", "thin", "thing", "think", "third", 
        "thirst", "this", "thorax", "thorn", "those", "though", "thought", "thread", "threat", "three", "thrill", "thrive", "throat", 
        "throb", "throne", "throng", "throw", "thrust", "thud", "thug", "thumb", "thump", "thunder", "thus", "ticket", "tide", "tidy", 
        "tie", "tiger", "tight", "tile", "till", "tilt", "time", "timer", "timid", "tin", "tiny", "tip", "tire", "tissue", "title", 
        "toad", "toast", "today", "toe", "together", "token", "told", "toll", "tomato", "tomb", "ton", "tone", "tongue", "tonic", 
        "tool", "tooth", "top", "topic", "topple", "torch", "torment", "torn", "tornado", "torso", "tortoise", "toss", "total", 
        "totem", "touch", "tough", "tour", "tourist", "tow", "towel", "tower", "town", "toxic", "toy", "trace", "track", "tract", 
        "trade", "traffic", "tragic", "trail", "train", "trait", "tram", "trance", "trap", "trash", "travel", "tray", "tread", "treat", 
        "treaty", "tree", "trek", "tremble", "trend", "trial", "tribe", "trick", "tried", "trim", "trio", "trip", "trite", "triumph", 
        "troop", "trophy", "trouble", "trousers", "trout", "truck", "true", "trumpet", "trunk", "trust", "truth", "try", "tub", "tube", 
        "tug", "tulip", "tumble", "tuna", "tune", "tunic", "tunnel", "turban", "turf", "turkey", "turn", "turtle", "tutor", "tweed", 
        "twelve", "twenty", "twice", "twig", "twilight", "twin", "twist", "two", "tycoon", "type", "tyrant", "ugly", "ulcer", "ultimate", 
        "umbrella", "uncle", "under", "undo", "unify", "union", "unit", "unite", "unity", "universe", "unknown", "unless", "unlike", 
        "until", "unusual", "upon", "upper", "uproar", "upset", "urban", "urge", "usage", "use", "used", "useful", "user", "usher", 
        "usual", "utility", "utmost", "utter", "vacant", "vacuum", "vague", "vain", "valet", "valid", "valley", "value", "valve", "van", 
        "vanish", "vanity", "vapor", "variable", "vast", "vault", "veal", "vector", "veer", "vegan", "vehicle", "veil", "vein", "velvet", 
        "vendor", "venom", "vent", "venue", "verb", "verdict", "verify", "verse", "version", "very", "vessel", "vest", "vet", "veto", 
        "vex", "via", "vial", "vibe", "vice", "victim", "victor", "video", "view", "vigil", "vigor", "vile", "village", "vine", "violin", 
        "viper", "viral", "virtual", "virus", "visa", "visor", "visual", "vital", "vivid", "vocal", "vodka", "vogue", "voice", "void", 
        "volcano", "volley", "volt", "volume", "vote", "vowel", "voyage", "wade", "wafer", "waffle", "wage", "wagon", "waist", "wait", 
        "waiter", "wake", "walk", "wall", "waltz", "wand", "want", "war", "ward", "warm", "warn", "warp", "wary", "wash", "wasp", 
        "waste", "watch", "water", "wave", "wax", "way", "weak", "wealth", "weapon", "wear", "weary", "weather", "weave", "web", "wed", 
        "wedding", "wedge", "weed", "week", "weep", "weigh", "weird", "welcome", "weld", "well", "west", "wet", "whale", "what", "wheat", 
        "wheel", "when", "where", "whet", "which", "while", "whim", "whip", "whirl", "whisker", "whisky", "whisper", "whistle", "white", 
        "who", "whole", "whom", "whose", "why", "wick", "wide", "widow", "width", "wife", "wig", "wild", "will", "willow", "win", 
        "wind", "window", "wine", "wing", "wink", "winner", "winter", "wipe", "wire", "wisdom", "wise", "wish", "wit", "witch", "with", 
        "wizard", "wobbly", "woe", "wolf", "woman", "womb", "wonder", "wood", "wool", "word", "work", "world", "worm", "worry", "worse", 
        "worst", "worth", "would", "wound", "wrap", "wrath", "wreath", "wreck", "wrist", "writ", "write", "writer", "wrong", "xerox", 
        "yacht", "yard", "yarn", "year", "yeast", "yell", "yellow", "yelp", "yes", "yet", "yield", "yogurt", "yoke", "yolk", "young", 
        "youth", "yo-yo", "zebra", "zero", "zest", "zinc", "zone", "zoom"
    ]
        
    def generate(self, length=16, use_lowercase=True, use_uppercase=True, 
                 use_digits=True, use_symbols=True, exclude_ambiguous=False, 
                 min_entropy: Optional[float] = None) -> str:
        """Generate a secure password."""
        
        # Calculate charset size for entropy estimation
        charset_size = 0
        if use_lowercase: charset_size += 26
        if use_uppercase: charset_size += 26
        if use_digits: charset_size += 10
        if use_symbols: charset_size += 32
        
        if exclude_ambiguous:
            # Approximate reduction
            if use_lowercase: charset_size -= 2 # l, o
            if use_uppercase: charset_size -= 2 # I, O
            if use_digits: charset_size -= 2    # 0, 1
        
        if charset_size == 0:
             raise ValueError("At least one character type must be selected")
             
        # If min_entropy is set, override length to meet entropy goal
        if min_entropy:
            # Entropy = length * log2(charset_size)
            # length = Entropy / log2(charset_size)
            needed_length = math.ceil(min_entropy / math.log2(charset_size))
            if needed_length > length:
                length = needed_length
        
        if length < 4:
            raise ValueError("Password length must be at least 4 characters")
            
        # Build character set
        charset = ""
        required = []
        
        if use_lowercase:
            chars = self.lowercase
            if exclude_ambiguous:
                chars = chars.replace('l', '').replace('o', '')
            charset += chars
            required.append(secrets.choice(chars))
            
        if use_uppercase:
            chars = self.uppercase
            if exclude_ambiguous:
                chars = chars.replace('I', '').replace('O', '')
            charset += chars
            required.append(secrets.choice(chars))
            
        if use_digits:
            chars = self.digits
            if exclude_ambiguous:
                chars = chars.replace('0', '').replace('1', '')
            charset += chars
            required.append(secrets.choice(chars))
            
        if use_symbols:
            charset += self.symbols
            required.append(secrets.choice(self.symbols))
            
        if not charset:
            raise ValueError("At least one character type must be selected")
            
        # Generate password ensuring at least one character from each selected type
        password_list = required.copy()
        
        for _ in range(length - len(required)):
            password_list.append(secrets.choice(charset))
            
        # Shuffle to avoid predictable patterns
        secrets.SystemRandom().shuffle(password_list)
        
        return ''.join(password_list)
        
    def generate_passphrase(self, word_count=4, separator='-', capitalize=False, min_entropy: Optional[float] = None) -> str:
        """Generate a passphrase using random words."""
        words = self.WORDS
        
        # Calculate entropy per word: log2(len(words))
        bits_per_word = math.log2(len(words))
        
        if min_entropy:
            # Calculate required words to meet entropy goal
            # We also have 1000 combinations for the random number at the end (~10 bits)
            # Total = (words * bits_per_word) + ~10
            required_words = math.ceil((min_entropy - 10) / bits_per_word)
            if required_words > word_count:
                word_count = required_words
        
        selected_words = [secrets.choice(words) for _ in range(word_count)]
        
        if capitalize:
            selected_words = [word.capitalize() for word in selected_words]
            
        passphrase = separator.join(selected_words)
        
        # Add a random number for extra entropy (0-9999 = ~13.3 bits)
        passphrase += separator + str(secrets.randbelow(10000))
        
        return passphrase


    def copy_to_clipboard(self, password):
        """Copy password to clipboard (macOS only)."""
        try:
            process = subprocess.Popen(
                'pbcopy', env={'LANG': 'en_US.UTF-8'}, stdin=subprocess.PIPE
            )
            process.communicate(password.encode('utf-8'))
            print("✓ Copied to clipboard")
        except Exception as e:
            print(f"⚠ Could not copy to clipboard: {e}")

class PasswordAnalyzer:
    """Analyze password strength."""
    
    def analyze(self, password):
        """Analyze password strength."""
        length = len(password)
        
        # Character set analysis
        has_lowercase = bool(re.search(r'[a-z]', password))
        has_uppercase = bool(re.search(r'[A-Z]', password))
        has_digit = bool(re.search(r'\d', password))
        has_symbol = bool(re.search(r'[^a-zA-Z0-9]', password))
        
        # Calculate entropy
        charset_size = 0
        if has_lowercase:
            charset_size += 26
        if has_uppercase:
            charset_size += 26
        if has_digit:
            charset_size += 10
        if has_symbol:
            charset_size += 32  # Approximate
            
        entropy = length * math.log2(charset_size) if charset_size > 0 else 0
        
        # Common patterns
        patterns = []
        if re.search(r'(.)\1{2,}', password):
            patterns.append("Repeated characters")
        if re.search(r'(012|123|234|345|456|567|678|789|890)', password):
            patterns.append("Sequential numbers")
        if re.search(r'(abc|bcd|cde|def|efg|fgh|ghi|hij|ijk|jkl|klm|lmn|mno|nop|opq|pqr|qrs|rst|stu|tuv|uvw|vwx|wxy|xyz)', password.lower()):
            patterns.append("Sequential letters")
        if password.lower() in ['password', 'admin', 'root', 'user', '12345']:
            patterns.append("Common/weak password")
            
        # Strength score
        score = 0
        if length >= 8:
            score += 1
        if length >= 12:
            score += 1
        if length >= 16:
            score += 1
        if has_lowercase:
            score += 1
        if has_uppercase:
            score += 1
        if has_digit:
            score += 1
        if has_symbol:
            score += 1
        if entropy >= 60:
            score += 1
        if entropy >= 80:
            score += 1
        if not patterns:
            score += 1
            
        # Strength rating
        if score <= 3:
            strength = "WEAK"
        elif score <= 6:
            strength = "MODERATE"
        elif score <= 8:
            strength = "STRONG"
        else:
            strength = "VERY STRONG"
            
        return {
            'length': length,
            'has_lowercase': has_lowercase,
            'has_uppercase': has_uppercase,
            'has_digit': has_digit,
            'has_symbol': has_symbol,
            'entropy': entropy,
            'patterns': patterns,
            'score': score,
            'strength': strength
        }
        
    def print_analysis(self, password):
        """Print password analysis."""
        analysis = self.analyze(password)
        
        print("\n" + "="*60)
        print("PASSWORD STRENGTH ANALYSIS")
        print("="*60)
        print(f"Length: {analysis['length']} characters")
        print(f"Entropy: {analysis['entropy']:.1f} bits")
        print(f"\nCharacter Types:")
        print(f"  Lowercase: {'✓' if analysis['has_lowercase'] else '✗'}")
        print(f"  Uppercase: {'✓' if analysis['has_uppercase'] else '✗'}")
        print(f"  Digits: {'✓' if analysis['has_digit'] else '✗'}")
        print(f"  Symbols: {'✓' if analysis['has_symbol'] else '✗'}")
        
        if analysis['patterns']:
            print(f"\n⚠ Weak Patterns Detected:")
            for pattern in analysis['patterns']:
                print(f"  - {pattern}")
                
        print(f"\nStrength Score: {analysis['score']}/10")
        print(f"Overall Strength: {analysis['strength']}")
        
        # Time to crack estimates (rough approximation)
        if analysis['entropy'] > 0:
            print(f"\nEstimated Time to Crack:")
            guesses_per_sec = 1_000_000_000  # 1 billion guesses/sec
            combinations = 2 ** analysis['entropy']
            seconds = combinations / (2 * guesses_per_sec)
            
            if seconds < 60:
                print(f"  < 1 minute")
            elif seconds < 3600:
                print(f"  ~{seconds/60:.0f} minutes")
            elif seconds < 86400:
                print(f"  ~{seconds/3600:.0f} hours")
            elif seconds < 31536000:
                print(f"  ~{seconds/86400:.0f} days")
            else:
                years = seconds / 31536000
                if years > 1_000_000_000:
                    print(f"  Billions of years")
                else:
                    print(f"  ~{years:.0f} years")


def main():
    """Main entry point."""
    parser = argparse.ArgumentParser(
        description='Password Generator & Strength Analyzer',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  # Generate default password
  %(prog)s
  
  # Generate 20-character password
  %(prog)s -l 20
  
  # Generate without symbols
  %(prog)s --no-symbols
  
  # Generate multiple passwords
  %(prog)s -n 5
  
  # Generate passphrase
  %(prog)s --passphrase
  
  # Analyze password strength
  %(prog)s --analyze "MyP@ssw0rd123"
        """
    )
    
    parser.add_argument(
        '-l', '--length',
        type=int,
        default=16,
        help='Password length (default: 16)'
    )
    
    parser.add_argument(
        '-n', '--count',
        type=int,
        default=1,
        help='Number of passwords to generate (default: 1)'
    )
    
    parser.add_argument(
        '--no-lowercase',
        action='store_true',
        help='Exclude lowercase letters'
    )
    
    parser.add_argument(
        '--no-uppercase',
        action='store_true',
        help='Exclude uppercase letters'
    )
    
    parser.add_argument(
        '--no-digits',
        action='store_true',
        help='Exclude digits'
    )
    
    parser.add_argument(
        '--no-symbols',
        action='store_true',
        help='Exclude symbols'
    )
    
    parser.add_argument(
        '--exclude-ambiguous',
        action='store_true',
        help='Exclude ambiguous characters (l, I, O, 0, 1)'
    )
    
    parser.add_argument(
        '--passphrase',
        action='store_true',
        help='Generate passphrase instead of password'
    )
    
    parser.add_argument(
        '--words',
        type=int,
        default=4,
        help='Number of words in passphrase (default: 4)'
    )
    
    parser.add_argument(
        '--analyze',
        metavar='PASSWORD',
        help='Analyze password strength'
    )
    
    parser.add_argument(
        '--entropy',
        type=float,
        help='Minimum entropy in bits (overrides length/word count)'
    )
    
    parser.add_argument(
        '--copy',
        action='store_true',
        help='Copy to clipboard (macOS only)'
    )

    args = parser.parse_args()
    
    generator = PasswordGenerator()
    analyzer = PasswordAnalyzer()
    
    if args.analyze:
        analyzer.print_analysis(args.analyze)
    elif args.passphrase:
        for _ in range(args.count):
            passphrase = generator.generate_passphrase(
                word_count=args.words, 
                min_entropy=args.entropy
            )
            print(passphrase)
            if args.count == 1:
                analyzer.print_analysis(passphrase)
                if args.copy:
                    generator.copy_to_clipboard(passphrase)
    else:
        for _ in range(args.count):
            password = generator.generate(
                length=args.length,
                use_lowercase=not args.no_lowercase,
                use_uppercase=not args.no_uppercase,
                use_digits=not args.no_digits,
                use_symbols=not args.no_symbols,
                exclude_ambiguous=args.exclude_ambiguous,
                min_entropy=args.entropy
            )
            print(password)
            if args.count == 1:
                analyzer.print_analysis(password)
                if args.copy:
                    generator.copy_to_clipboard(password)


if __name__ == '__main__':
    main()
