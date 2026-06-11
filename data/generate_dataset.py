"""
Synthetic training dataset generator for the Email Threat Detector.

Generates data/sample_emails.csv with columns: text,label
Five categories: safe, phishing, threatening, blackmail, harassment
115+ varied samples per category (600+ total) built from templates
with randomized slot-filling so the classifier sees lexical variety.

For academic / defensive (detection) use only.
"""

import csv
import os
import random

random.seed(42)

OUT_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "sample_emails.csv")

# ---------------------------------------------------------------- slot pools
NAMES = ["Rahul", "Priya", "Ankit", "Sneha", "David", "Maria", "John", "Aisha",
         "Karan", "Emily", "Vikram", "Sarah", "Arjun", "Lisa", "Rohan", "Nina"]
COMPANIES = ["Acme Corp", "TechNova", "BlueRiver Ltd", "Zenith Systems",
             "GlobalSoft", "Innovexa", "PrimeWorks", "NexGen Solutions"]
PROJECTS = ["Q3 report", "client onboarding", "website redesign", "audit checklist",
            "marketing plan", "sprint review", "budget proposal", "annual review"]
BANKS = ["SBI", "HDFC Bank", "ICICI Bank", "Chase", "Wells Fargo", "PayPal",
         "Axis Bank", "Bank of America", "Citibank"]
SERVICES = ["Netflix", "Amazon", "Apple ID", "Microsoft 365", "Google account",
            "Instagram", "Facebook", "LinkedIn", "Spotify"]
AMOUNTS = ["$500", "$1,000", "$2,500", "0.05 BTC", "0.1 BTC", "$750 in Bitcoin",
           "$3,000", "200 USD", "0.02 BTC", "$5,000"]
HOURS = ["24 hours", "48 hours", "12 hours", "72 hours", "3 days", "one week"]
DAYS = ["Monday", "Tuesday", "Wednesday", "Thursday", "Friday"]
TIMES = ["10 AM", "2 PM", "11:30 AM", "4 PM", "9 AM", "3:15 PM"]
LINKS = ["http://secure-verify-login.com", "http://account-update-center.net",
         "http://bit.ly/3xKt2", "http://bank-alerts-verify.info",
         "http://login-confirmation.co", "http://reward-claim-portal.net"]
INSULTS = ["pathetic", "worthless", "useless", "a complete loser", "an embarrassment",
           "a disgrace", "a joke", "disgusting"]
PLACES = ["your office", "your college", "your apartment", "your gym",
          "the parking lot", "your neighborhood", "your bus stop"]


def fill(template):
    return template.format(
        name=random.choice(NAMES),
        company=random.choice(COMPANIES),
        project=random.choice(PROJECTS),
        bank=random.choice(BANKS),
        service=random.choice(SERVICES),
        amount=random.choice(AMOUNTS),
        hours=random.choice(HOURS),
        day=random.choice(DAYS),
        time=random.choice(TIMES),
        link=random.choice(LINKS),
        insult=random.choice(INSULTS),
        place=random.choice(PLACES),
    )


# ---------------------------------------------------------------- templates
SAFE = [
    "Subject: Meeting reminder. Hi {name}, just a reminder that our team meeting is scheduled for {day} at {time}. Please bring your notes on the {project}. Thanks!",
    "Subject: Invoice attached. Dear {name}, please find attached the invoice for last month's services from {company}. Payment is due within 30 days. Regards, Accounts Team.",
    "Hi {name}, hope you're doing well. Could you share the latest draft of the {project} when you get a chance? No rush, end of week is fine.",
    "Subject: Welcome aboard! Hello {name}, welcome to {company}! Your onboarding session starts {day} at {time}. HR will share your credentials separately.",
    "Hey {name}, lunch on {day}? There's a new place near the office I want to try. Let me know!",
    "Subject: Minutes of meeting. Team, attached are the minutes from today's discussion on the {project}. Action items are highlighted. Please review by {day}.",
    "Dear {name}, thank you for your purchase. Your order has been shipped and should arrive within 5-7 business days. Track it from your account dashboard.",
    "Subject: Leave approval. Hi {name}, your leave request for next {day} has been approved. Please ensure your tasks on the {project} are handed over.",
    "Hello team, the quarterly town hall is on {day} at {time}. Agenda includes updates on the {project} and Q&A with leadership. See you there.",
    "Hi {name}, great catching up at the conference last week. As discussed, I'm sharing the whitepaper from {company}. Would love your feedback.",
    "Subject: Password changed successfully. Hi {name}, this is a confirmation that you updated your account password today. If this was you, no action is needed.",
    "Subject: Appointment confirmation. Dear {name}, your dental appointment is confirmed for {day} at {time}. Please arrive 10 minutes early.",
    "Hi {name}, the library books you reserved are ready for pickup. They will be held at the front desk until {day}.",
    "Subject: Newsletter - June edition. Hello {name}, here's what's new at {company} this month: product updates, team highlights, and upcoming webinars.",
    "Hey {name}, can you review my pull request when free? It's the fix for the login bug we discussed in standup.",
    "Subject: Travel itinerary. Dear {name}, your flight is confirmed for {day}. Web check-in opens 48 hours before departure. Have a pleasant journey.",
    "Hi {name}, attaching the syllabus and previous year question papers for the exam. Focus on modules 3 and 4 as discussed.",
    "Subject: Performance review scheduled. Hi {name}, your annual review with your manager is on {day} at {time}. Please complete your self-assessment beforehand.",
    "Hello {name}, the {project} milestone was completed ahead of schedule. Great work by everyone involved. Celebration lunch on {day}!",
    "Subject: Subscription renewal. Dear customer, your {service} subscription renews on {day}. No action needed if you wish to continue.",
    "Hi {name}, reminder that the electricity maintenance is scheduled for {day} morning. Power will be down from 9 AM to 11 AM in our block.",
    "Subject: Interview schedule. Dear {name}, thank you for applying to {company}. Your technical interview is scheduled for {day} at {time} over Google Meet.",
    "Hey {name}, sending over the photos from the team outing. Feel free to share them in the group. Good times!",
    "Subject: Gym membership update. Hi {name}, your membership has been renewed. New yoga classes start {day} at {time}. See you there!",
]

PHISHING = [
    "Subject: Urgent: Your {bank} account has been suspended. Dear customer, unusual activity was detected on your account. Click here to verify your identity immediately: {link} Failure to act within {hours} will result in permanent suspension.",
    "Subject: Security Alert. Your {service} account was accessed from an unrecognized device. If this wasn't you, confirm your password now at {link} to avoid being locked out.",
    "Subject: Congratulations! You are our lucky winner! Dear {name}, you have won a prize of {amount} in our annual lottery draw. Claim your reward within {hours} by submitting your bank details here: {link}",
    "Subject: Payment failed - action required. Dear customer, your {service} payment could not be processed. Update your billing information within {hours} to avoid interruption: {link}",
    "Subject: Verify your account. Dear {bank} user, as part of our security upgrade you must re-confirm your login credentials. Click here to login and verify: {link} This is mandatory for all customers.",
    "Subject: Your package is on hold. Dear {name}, your parcel could not be delivered due to unpaid customs fees of {amount}. Pay now to release your package: {link}",
    "Subject: Tax refund notification. Dear taxpayer, you are eligible for a refund of {amount}. Submit your bank account details at {link} within {hours} to receive your refund.",
    "Subject: Account will be deleted. Final warning: your {service} account will be permanently deleted due to inactivity. To keep your account, confirm your details immediately: {link}",
    "Subject: Unusual sign-in activity. We detected a login to your {service} account from a new location. Verify it was you or your account will be restricted. Review activity now: {link}",
    "Subject: Exclusive offer expires today! {name}, claim your free gift card worth {amount} from {company}. Limited time only - act now before the offer ends: {link}",
    "Subject: Invoice overdue - immediate payment required. Dear {name}, your invoice from {company} is overdue. To avoid legal action, complete payment through our secure portal: {link}",
    "Subject: Your {bank} debit card is blocked. Dear customer, your card has been temporarily blocked due to suspicious transactions. Unblock it by confirming your card number at {link}",
    "Subject: HR - updated salary structure. Dear employee, please login to the employee portal to view your revised salary details for this quarter: {link} Use your corporate email and password.",
    "Subject: You've received a secure document. {name} from {company} shared a confidential file with you. Sign in with your email password to view the document: {link}",
    "Subject: KYC update required. Dear {bank} customer, your KYC has expired. Your account will be frozen within {hours} unless you update your details here: {link}",
    "Subject: Reward points expiring! Dear customer, your {amount} worth of reward points expire today. Redeem now by logging in: {link} Don't miss out on this limited time offer.",
    "Subject: Action needed: mailbox storage full. Your mailbox has exceeded its storage limit. Click here to upgrade your storage for free and avoid losing emails: {link}",
    "Subject: Confirm your prize delivery. Dear winner, your lottery prize of {amount} is ready for transfer. We just need your account number and a small processing fee. Reply urgently or claim at {link}",
    "Subject: Suspicious transaction alert. A purchase of {amount} was made using your {bank} card. If you did not authorize this, dispute the charge immediately at {link}",
    "Subject: Your subscription has been renewed for {amount}. If you did not authorize this {service} charge, call our support line or cancel the payment here within {hours}: {link}",
    "Subject: Job offer - work from home. Dear {name}, you have been selected for a part-time position paying {amount} per week. To accept, register with your personal and bank details: {link}",
    "Subject: WhatsApp verification required. Your account will be deactivated. Verify your number now to continue using the service: {link} This is your final notice.",
]

THREATENING = [
    "Subject: You will regret this. I know where you live, {name}. Keep ignoring my messages and you will see what happens to people who cross me.",
    "I saw you at {place} yesterday. I am watching you. One wrong move and you will pay for what you did.",
    "Subject: Final warning. Drop the complaint by {day} or I will make sure you suffer. This is not a joke. You have been warned.",
    "You think you can get away with this? I will find you wherever you go. Your time is running out.",
    "Subject: Watch your back. People who talk too much end up hurt. Keep your mouth shut about what you saw or you will regret it.",
    "I know your daily routine, {name}. I know when you leave {place}. If you go to the police, things will get very bad for you.",
    "Stop the project or I will destroy everything you have built. I will come after you and everyone you care about.",
    "Subject: This is your last chance. You have until {day} to fix what you did. After that, I will make you pay in ways you cannot imagine.",
    "You humiliated me in front of everyone. I do not forget. I do not forgive. You will suffer the way I suffered.",
    "Subject: I am closer than you think. I followed you home from {place} last night. Next time I will not just watch.",
    "If you testify in court, you will not make it to the hearing. Think about your family before you decide.",
    "Keep my name out of your mouth or I will hurt you. I am done with warnings. The next message will not be words.",
    "Subject: You can't hide. Changing your number will not help, {name}. I will always find a way to reach you. You should be very afraid.",
    "You took everything from me. Now I will take everything from you. Starting with your peace of mind, ending with much worse.",
    "I have been waiting outside {place}. One of these days you will walk out and I will be there. You will regret ever crossing me.",
    "Subject: Time is up. You ignored every warning. Now whatever happens to you is your own fault. Watch your back every single day.",
    "Tell your boss to cancel the deal by {day} or there will be consequences for you and your team. We know where each of you lives.",
    "You will regret what you did to me for the rest of your days. I promise you that. Every day I am getting closer.",
]

BLACKMAIL = [
    "Subject: I have your private photos. Hello {name}, I gained access to your device and copied your personal files. Pay {amount} to my Bitcoin wallet within {hours} or everything gets sent to your contacts.",
    "I recorded you through your webcam. You know exactly what footage I am talking about. Transfer {amount} in crypto or the video goes to your family and your employer.",
    "Subject: Your secret is not safe. I know what you did and I have proof. {amount} buys my silence. You have {hours}. Do not test me.",
    "Hello, I hacked your email and downloaded all your conversations. Unless you send {amount} to the wallet address below, your messages will be leaked publicly.",
    "Subject: Payment required for silence. I have screenshots of your private chats. Pay {amount} by {day} or I will expose everything to your contacts list, one by one.",
    "Your browsing history is in my hands. Imagine your colleagues at {company} seeing it. {amount} in Bitcoin and this all goes away. The clock is ticking.",
    "Subject: Last chance to keep this private. I have compromising photos of you. Send money - {amount} - or they get posted online with your name attached.",
    "We breached your account and copied your private data. This is a business transaction: {amount} within {hours}, or your files are sold and leaked. Your choice.",
    "Subject: Read this carefully. I know about the affair. Your spouse does not - yet. {amount} keeps it that way. Reply for payment instructions. You have until {day}.",
    "I have full access to your cloud storage including your private albums. Pay {amount} or else everything will be shared with everyone in your address book.",
    "Subject: Ransom notice. Your company files from {company} are encrypted and copied. Pay {amount} in crypto for the decryption key, or the data is published. {hours} to comply.",
    "Think about your reputation, {name}. The documents I have would destroy your career. A simple transfer of {amount} and you never hear from me again.",
    "Subject: Do not involve the police. I have the video. The moment you contact anyone, it gets uploaded. {amount} to the wallet below buys it back, permanently.",
    "Your personal photos are now mine. Pay {amount} within {hours} or they get sent to your boss, your parents, and posted online with your handle tagged.",
    "Subject: Invoice for my silence. Consider this a bill: {amount}, payable in Bitcoin by {day}. The product you are buying is my silence about what I found on your device.",
    "I copied your contact list and your private gallery. One payment of {amount} and I delete everything. Refuse, and I start messaging your contacts on {day}.",
    "Subject: We need to talk about the photos. You should be more careful with your devices, {name}. {amount} in crypto and this stays between us. Otherwise, exposure.",
    "Your secrets cost {amount}. That is cheap compared to losing your job at {company}. Transfer to the wallet below. You have {hours} before I leak it all.",
]

HARASSMENT = [
    "Subject: Everyone knows what you are. You are {insult} and everyone at {company} laughs at you behind your back. Nobody likes you.",
    "Why do you even show up to {place}? You are {insult}. Stop embarrassing yourself, freak.",
    "Subject: A daily reminder. Just writing again to remind you that you are {insult}. I will keep sending these every day. You can't block me forever.",
    "Saw your post today. Pathetic as always. You are ugly inside and out and everyone agrees with me. Stop posting, nobody wants to see your face.",
    "You are such an idiot, {name}. Honestly the most {insult} person I have ever met. How do you live with yourself?",
    "Subject: You don't belong here. People like you should not be allowed at {place}. You are disgusting and everyone wishes you would leave.",
    "Stop pretending people care about you. They don't. You are {insult} and you always will be. Nobody likes you, nobody ever did.",
    "Subject: Yes, it's me again. Sixth email this week. I will keep making new accounts no matter how many you block. You deserve every word of this, loser.",
    "Your presentation today was a joke, just like you. {insult}. Do everyone a favor and quit before you embarrass the team again.",
    "I created a group just to share screenshots of your posts so everyone can laugh at how {insult} you are. You are the office joke, {name}.",
    "Subject: Look at yourself. Honestly, how do you go out looking like that? You are ugly, you are {insult}, and people whisper about you at {place} constantly.",
    "Nobody asked for your opinion, freak. Every time you speak everyone cringes. You are {insult} and the whole class knows it.",
    "Subject: You can't escape me. New number, same message: you are {insult}. I will keep texting, emailing, commenting. Get used to it.",
    "Hey {name}, heard you had a rough day at {place}. Good. You deserve to feel as worthless as you are. Everyone is laughing at you.",
    "You are a pathetic excuse for a colleague. Stop trying so hard, it's embarrassing. People only keep you around to laugh at you.",
    "Subject: The group agrees. We took a vote at {place} and everyone agrees you are the most {insult} person around. Even your friends voted yes.",
    "Quit posting your music, it's garbage just like you. You have no talent, you are {insult}, and the comments section agrees with me.",
    "Every single day I will be here to remind you: you are nothing, you are {insult}, and nobody would even notice you were gone.",
]


def build_rows():
    rows = []
    spec = [
        ("safe", SAFE, 130),
        ("phishing", PHISHING, 130),
        ("threatening", THREATENING, 115),
        ("blackmail", BLACKMAIL, 115),
        ("harassment", HARASSMENT, 115),
    ]
    for label, templates, target in spec:
        produced = 0
        pool = []
        while produced < target:
            if not pool:
                pool = templates[:]
                random.shuffle(pool)
            template = pool.pop()
            rows.append((fill(template), label))
            produced += 1
    random.shuffle(rows)
    return rows


def main():
    rows = build_rows()
    with open(OUT_PATH, "w", newline="", encoding="utf-8") as f:
        writer = csv.writer(f)
        writer.writerow(["text", "label"])
        writer.writerows(rows)
    counts = {}
    for _, label in rows:
        counts[label] = counts.get(label, 0) + 1
    print(f"Wrote {len(rows)} rows to {OUT_PATH}")
    for k, v in sorted(counts.items()):
        print(f"  {k}: {v}")


if __name__ == "__main__":
    main()
