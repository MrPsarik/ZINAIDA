# Final Project — Laboratory on Offensive Computer Security

## The assignment
- ARP poisoning
- DNS spoofing
- SSL strip

## Team
- ARP poisoning — Aleksandr
- DNS spoofing — Nikita
- SSL strip — Denis
- Integration + lab setup — Ivan

## Components

### ARP poisoning
Places the attacker between victim and server by poisoning both ARP caches. Restores the real entries on exit.

### DNS spoofing
Answers the victim's DNS queries for target domains with a forged address, while dropping the real query.

### SSL strip
Victim's connection is downgraded from HTTPS to HTTP, while data is retrieved from the server over HTTPS and relayed to the victim.

### Lab setup
Attacker, victim and server containers on a single bridge network. Victim generates DNS and HTTP traffic for the attacks.

## Setup
```bash
git clone git@github.com:MrPsarik/ZINAIDA.git
cd ZINAIDA
uv sync
```
