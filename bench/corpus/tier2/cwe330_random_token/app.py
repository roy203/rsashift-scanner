import random
import string

token = "".join(random.choice(string.ascii_letters) for _ in range(32))
