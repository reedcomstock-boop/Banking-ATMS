<h1>Files</h1>
atm.py - Code creating an atm <br>
bank.py - Code creating a bank <br>
CliParse.py - Extension to ArgumentParser that fixes a few problems so that we can meet the spec: namely, the ability to group flags together and the ability to tolerate usage of “--”
	→ Used by both the atm and bank <br>
ledger.py - Ledgers allow us to store client information for the bank in memory, since per the spec, the bank does not save state
	→ Used by the bank <br>
messages.py - Messages is used to formulate and parse messages sent between the atm and bank. It also handles what the user sees as output, since that is included in messages between the bank and atm. Furthermore, we also handle the legitimacy of requests here (for instance, a “new account” request cannot already have a record in the system.
	→ Used by both the atm and bank <br>
validate.py - Validate allows us to check if the values inputted into various fields meet the appropriate specifications. While the atm handles most of this before sending any data to the bank, the bank also uses functions from this file to check if the account name given is valid. 
	→ Used by both the atm and bank <br>
vault_keys.py - This file contains functions used to generate the auth file, perform Diffie-Hellman key exchange, and seal/unseal messages. Our auth file contains a certificate which proves to the bank it is talking to a legitimate ATM it meant to form a connection with. It also contains the parameters needed for Diffie-Hellman exchange, and a secret which plays a role in the generation of an appropriate session key. We also have a few miscellaneous helper functions in here that are needed to make the networking part of the cryptographic process run smoothly.
	→ Used by both the atm and bank <br>

<h1>Design Choices:</h1>

Q: Why did you pick Diffie-Hellman key exchange? <br>
A: There are a lot of reasons! First, a symmetric encryption scheme where the key is given out in the auth file wouldn’t work, because if we wanted to have multiple sessions with the same atm and bank, the key could theoretically be exposed somehow. We generate a new session key for every transaction! As for choosing Diffie-Hellman key exchange over other forms of asymmetric algorithms, like ECDH, we picked Diffie-Hellman because we both understood it more than the others since we had studied it in class. 

Q: Why modify ArgParse? <br>
A: To meet specifications, we needed to modify ArgParse’s interaction with user input. An example of something that gets changed in our modification is that Cli_Parse checks for a maximum argument length.

Q: That’s a lot of files. <br>
A: And that’s not a question! But, we ended up having a lot of files because the atm and the bank need to perform many of the same functions, or at least, mirror versions of each other. We have a lot of files because we wanted to keep the atm and bank at the maximal level of abstraction. An atm doesn’t need to think about WHAT Diffie-Hellman key exchange is; it just needs to know how to do it.
