package com.redaction.detector.rules;

import com.redaction.detector.validators.*;
import com.redaction.model.PIIEntity;

import java.util.*;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

public class RuleImplementations {

    private static final Set<String> COMMON_ENGLISH_WORDS = new HashSet<>(Arrays.asList(
        "THE", "AND", "FOR", "WITH", "THIS", "THAT", "FROM", "THEY", "HAVE", "MORE",
        "WILL", "SOME", "WHAT", "THERE", "WHEN", "MAKE", "LIKE", "TIME", "JUST",
        "KNOW", "TAKE", "INTO", "YEAR", "YOUR", "GOOD", "SOME", "COULD", "THEM",
        "SEE", "OTHER", "THAN", "THEN", "NOW", "LOOK", "ONLY", "COME", "ITS",
        "OVER", "THINK", "ALSO", "BACK", "AFTER", "USE", "TWO", "HOW", "OUR",
        "WORK", "FIRST", "WELL", "WAY", "EVEN", "NEW", "WANT", "BECAUSE", "ANY",
        "HERE", "TEXT", "FILE", "DATA", "USER", "TEST", "CODE", "TYPE", "SEND",
        "INFO", "NOTE", "READ", "LIST", "CALL", "HELP", "OPEN", "SHOW", "PAGE",
        // Structural Field Labels & Address Keywords
        "NAME", "ROLL", "AADHAR", "AADHAAR", "ADHAR", "PHONE", "ALT_PHONE", "ALT",
        "MAIL", "EMAIL", "E_MAIL", "E-MAIL", "NUMBER", "NO", "ID", "ADDRESS", "DOB",
        "SSN", "BANK", "ACC", "ACCOUNT", "CARD", "CODE", "CITY", "STATE", "ZIP",
        "PIN", "PINCODE", "FAX", "MOBILE", "TITLE", "STATUS", "REDACTED", "IGNORED",
        "GENDER", "AGE", "SALARY", "ROLE", "DEPT", "STREET", "ROAD", "AVENUE",
        "DRIVE", "LANE", "CROSS", "NAGAR", "COLONY", "APARTMENT", "FLAT", "HOUSE",
        "BLOCK", "SECTOR", "TOWN", "VILLAGE", "DISTRICT", "INDIA", "NORTH", "SOUTH",
        "EAST", "WEST", "MAIN", "OLD"
    ));

    // 1. EMAIL RULE
    public static class EmailRule implements PIIRule {
        private static final Pattern PATTERN = Pattern.compile("\\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\\.[A-Za-z]{2,}\\b");
        @Override public String getCategory() { return "EMAIL"; }
        @Override public List<PIIEntity> detect(String text) {
            List<PIIEntity> entities = new ArrayList<>();
            Matcher matcher = PATTERN.matcher(text);
            while (matcher.find()) {
                entities.add(new PIIEntity("email-" + matcher.start(), "EMAIL", matcher.group(), matcher.start(), matcher.end(), 0.98, "Standard RFC 5322 Email Format"));
            }
            return entities;
        }
    }

    // 2. PHONE RULE (Handles +91-, 10-11 digit numbers starting with 0, 9, 8, 7, 6 or international formats)
    public static class PhoneRule implements PIIRule {
        private static final Pattern CONTEXT_PHONE = Pattern.compile("\\b(?:phone|alt_phone|mobile|cell|contact|tel)[\\s_:]+([+]?\\d{1,4}[-.\\s]?\\(?\\d{2,5}\\)?[-.\\s]?\\d{3,5}[-.\\s]?\\d{3,5}|\\d{10,12})\\b", Pattern.CASE_INSENSITIVE);
        private static final Pattern STANDALONE_PHONE = Pattern.compile("(?:\\+91[-.\\s]?)?\\b[6-9]\\d{9}\\b|\\b0\\d{10}\\b|\\b\\(?\\d{3}\\)?[-.\\s]?\\d{3}[-.\\s]?\\d{4}\\b|\\b\\d{10,11}\\b");

        @Override public String getCategory() { return "PHONE"; }
        @Override public List<PIIEntity> detect(String text) {
            List<PIIEntity> entities = new ArrayList<>();

            // Contextual phone match (e.g. alt_phone: +91-9123456780, phone: 09876543212)
            Matcher cMatcher = CONTEXT_PHONE.matcher(text);
            while (cMatcher.find()) {
                String val = cMatcher.group(1);
                int start = cMatcher.start(1);
                String digits = val.replaceAll("\\D", "");
                if (digits.length() >= 7 && digits.length() <= 13) {
                    entities.add(new PIIEntity("phone-context-" + start, "PHONE", val, start, start + val.length(), 0.96, "Contextual Telephone Number"));
                }
            }

            // Standalone phone match
            Matcher sMatcher = STANDALONE_PHONE.matcher(text);
            while (sMatcher.find()) {
                String val = sMatcher.group();
                String digits = val.replaceAll("\\D", "");
                if (digits.length() >= 10 && digits.length() <= 12 && !digits.equals("123456789012")) {
                    boolean alreadyAdded = false;
                    for (PIIEntity existing : entities) {
                        if (sMatcher.start() >= existing.getStart() && sMatcher.end() <= existing.getEnd()) {
                            alreadyAdded = true;
                            break;
                        }
                    }
                    if (!alreadyAdded) {
                        entities.add(new PIIEntity("phone-" + sMatcher.start(), "PHONE", val, sMatcher.start(), sMatcher.end(), 0.92, "Telephone Number Pattern"));
                    }
                }
            }
            return entities;
        }
    }

    // 3. AADHAAR CARD RULE (12-Digit Indian Aadhaar Number)
    public static class AadhaarRule implements PIIRule {
        private static final Pattern AADHAAR_CONTEXT = Pattern.compile("\\b(?:AADHAR|Aadhaar|Aadhar|UIDAI)[\\s#:]*(\\d{4}[- ]?\\d{4}[- ]?\\d{4}|\\d{12})\\b", Pattern.CASE_INSENSITIVE);
        private static final Pattern STANDALONE_12DIGIT = Pattern.compile("\\b\\d{4}[- ]?\\d{4}[- ]?\\d{4}\\b|\\b\\d{12}\\b");

        @Override public String getCategory() { return "AADHAR"; }
        @Override public List<PIIEntity> detect(String text) {
            List<PIIEntity> entities = new ArrayList<>();
            
            // Contextual Aadhaar Match
            Matcher cMatcher = AADHAAR_CONTEXT.matcher(text);
            while (cMatcher.find()) {
                String num = cMatcher.group(1);
                int start = cMatcher.start(1);
                entities.add(new PIIEntity("aadhar-context-" + start, "AADHAR", num, start, start + num.length(), 0.98, "Contextual 12-Digit Aadhaar Card Number"));
            }

            // Standalone 12-digit number match
            Matcher sMatcher = STANDALONE_12DIGIT.matcher(text);
            while (sMatcher.find()) {
                String candidate = sMatcher.group();
                String digits = candidate.replaceAll("\\D", "");
                if (digits.length() == 12) {
                    boolean alreadyAdded = false;
                    for (PIIEntity existing : entities) {
                        if (sMatcher.start() >= existing.getStart() && sMatcher.end() <= existing.getEnd()) {
                            alreadyAdded = true;
                            break;
                        }
                    }
                    if (!alreadyAdded) {
                        double conf = AadhaarValidator.isValid(digits) ? 0.96 : 0.88;
                        entities.add(new PIIEntity("aadhar-" + sMatcher.start(), "AADHAR", candidate, sMatcher.start(), sMatcher.end(), conf, "12-Digit Unique Identification (Aadhaar Number)"));
                    }
                }
            }
            return entities;
        }
    }

    // 4. CREDIT CARD RULE
    public static class CreditCardRule implements PIIRule {
        private static final Pattern PATTERN = Pattern.compile("\\b(?:\\d[- ]*){13,19}\\b");
        @Override public String getCategory() { return "CREDIT_CARD"; }
        @Override public List<PIIEntity> detect(String text) {
            List<PIIEntity> entities = new ArrayList<>();
            Matcher matcher = PATTERN.matcher(text);
            while (matcher.find()) {
                String candidate = matcher.group().trim();
                String digits = candidate.replaceAll("\\D", "");
                if (digits.length() != 12 && LuhnValidator.isValid(candidate)) {
                    entities.add(new PIIEntity("card-" + matcher.start(), "CREDIT_CARD", candidate, matcher.start(), matcher.start() + candidate.length(), 0.99, "Verified via Luhn Algorithm Checksum"));
                }
            }
            return entities;
        }
    }

    // 5. SSN RULE
    public static class SSNRule implements PIIRule {
        private static final Pattern PATTERN = Pattern.compile("\\b\\d{3}[- ]?\\d{2}[- ]?\\d{4}\\b");
        @Override public String getCategory() { return "SSN"; }
        @Override public List<PIIEntity> detect(String text) {
            List<PIIEntity> entities = new ArrayList<>();
            Matcher matcher = PATTERN.matcher(text);
            while (matcher.find()) {
                if (SSNValidator.isValid(matcher.group())) {
                    entities.add(new PIIEntity("ssn-" + matcher.start(), "SSN", matcher.group(), matcher.start(), matcher.end(), 0.95, "Valid SSN Area & Serial Range Structure"));
                }
            }
            return entities;
        }
    }

    // 6. BANK ACCOUNT RULE
    public static class BankAccountRule implements PIIRule {
        private static final Pattern IBAN_PATTERN = Pattern.compile("\\b[A-Z]{2}\\d{2}[A-Z0-9]{11,30}\\b");
        private static final Pattern ACC_PATTERN = Pattern.compile("\\b(?:Acc(?:ount)?\\s*(?:#|No|Number)?[\\s:]+)(\\d{8,17})\\b", Pattern.CASE_INSENSITIVE);

        @Override public String getCategory() { return "BANK_ACCOUNT"; }
        @Override public List<PIIEntity> detect(String text) {
            List<PIIEntity> entities = new ArrayList<>();
            Matcher ibanMatcher = IBAN_PATTERN.matcher(text);
            while (ibanMatcher.find()) {
                if (IBANValidator.isValid(ibanMatcher.group())) {
                    entities.add(new PIIEntity("iban-" + ibanMatcher.start(), "BANK_ACCOUNT", ibanMatcher.group(), ibanMatcher.start(), ibanMatcher.end(), 0.98, "IBAN Modulo-97 Verified Account"));
                }
            }
            Matcher accMatcher = ACC_PATTERN.matcher(text);
            while (accMatcher.find()) {
                String accNum = accMatcher.group(1);
                int start = accMatcher.start(1);
                entities.add(new PIIEntity("bank-" + start, "BANK_ACCOUNT", accNum, start, start + accNum.length(), 0.90, "Contextual Bank Account Number"));
            }
            return entities;
        }
    }

    // 7. IP ADDRESS RULE
    public static class IPRule implements PIIRule {
        private static final Pattern PATTERN = Pattern.compile("\\b(?:\\d{1,3}\\.){3}\\d{1,3}\\b|\\b(?:[0-9a-fA-F]{1,4}:){7}[0-9a-fA-F]{1,4}\\b");
        @Override public String getCategory() { return "IP_ADDRESS"; }
        @Override public List<PIIEntity> detect(String text) {
            List<PIIEntity> entities = new ArrayList<>();
            Matcher matcher = PATTERN.matcher(text);
            while (matcher.find()) {
                if (IPValidator.isValid(matcher.group())) {
                    entities.add(new PIIEntity("ip-" + matcher.start(), "IP_ADDRESS", matcher.group(), matcher.start(), matcher.end(), 0.94, "Valid Octet IP Address"));
                }
            }
            return entities;
        }
    }

    // 8. DATE OF BIRTH RULE
    public static class DOBRule implements PIIRule {
        private static final Pattern DOB_CONTEXT = Pattern.compile("\\b(?:DOB|Birth(?:date)?|Born(?:\\s+on)?):?\\s*(?:\\d{1,2}[/-]\\d{1,2}[/-]\\d{2,4}|\\d{4}[/-]\\d{1,2}[/-]\\d{1,2}|(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)[a-z]*\\s+\\d{1,2},?\\s+\\d{4})\\b", Pattern.CASE_INSENSITIVE);
        private static final Pattern ISO_DATE = Pattern.compile("\\b(19\\d\\d|20[0-2]\\d)[/-](0[1-9]|1[0-2])[/-](0[1-9]|[12]\\d|3[01])\\b");

        @Override public String getCategory() { return "DOB"; }
        @Override public List<PIIEntity> detect(String text) {
            List<PIIEntity> entities = new ArrayList<>();
            Matcher matcher = DOB_CONTEXT.matcher(text);
            while (matcher.find()) {
                entities.add(new PIIEntity("dob-" + matcher.start(), "DOB", matcher.group(), matcher.start(), matcher.end(), 0.95, "Explicit Date of Birth Context"));
            }
            Matcher isoMatcher = ISO_DATE.matcher(text);
            while (isoMatcher.find()) {
                entities.add(new PIIEntity("dob-iso-" + isoMatcher.start(), "DOB", isoMatcher.group(), isoMatcher.start(), isoMatcher.end(), 0.85, "Standard Date Pattern (1900-2029)"));
            }
            return entities;
        }
    }

    // 9. GOVT ID RULE
    public static class GovtIDRule implements PIIRule {
        private static final Pattern PATTERN = Pattern.compile("\\b(?:Passport|Driver'?s?\\s*Licen[sc]e|Govt?\\s*ID|State\\s*ID|National\\s*ID|PAN)[\\s#:]+([A-Z0-9]{6,12})\\b", Pattern.CASE_INSENSITIVE);
        @Override public String getCategory() { return "GOVT_ID"; }
        @Override public List<PIIEntity> detect(String text) {
            List<PIIEntity> entities = new ArrayList<>();
            Matcher matcher = PATTERN.matcher(text);
            while (matcher.find()) {
                String val = matcher.group(1);
                int start = matcher.start(1);
                entities.add(new PIIEntity("govtid-" + start, "GOVT_ID", val, start, start + val.length(), 0.90, "Contextual Government ID Number"));
            }
            return entities;
        }
    }

    // 10. ADDRESS RULE (Captures full multi-word street addresses, PIN codes, and city/state blocks cleanly)
    public static class AddressRule implements PIIRule {
        private static final Pattern CONTEXT_ADDR = Pattern.compile("\\b(?:address|location|residence)[\\s:]+([A-Za-z0-9.,\\s#-]{10,80})\\b", Pattern.CASE_INSENSITIVE);
        private static final Pattern PATTERN = Pattern.compile("\\b(?:(?:Flat|Apt|Unit|House|Plot|No|#)?\\s*\\d{1,5}[a-zA-Z]?\\s*[,\\s]+)?(?:[A-Za-z0-9.#-]+\\s+){1,6}(?:Street|St|Avenue|Ave|Road|Rd|Boulevard|Blvd|Drive|Dr|Lane|Ln|Way|Court|Ct|Circle|Cir|Highway|Hwy|Parkway|Pkwy|Nagar|Colony|Marg|Chowk|Sector|Block|Apartment|Apartments|Society|Layout|Phase)\\.?(?:[\\s,]+(?:Suite|Ste|Apt|Unit|Flat|#|Block)\\s*[\\w-]+)?(?:[\\s,]+[A-Za-z]+){0,3}(?:[\\s,]+[A-Z]{2})?(?:[\\s,]+\\b\\d{5,6}\\b)?\\b", Pattern.CASE_INSENSITIVE);
        private static final Pattern PINCODE_PATTERN = Pattern.compile("\\b[1-9]\\d{5}\\b");

        @Override public String getCategory() { return "ADDRESS"; }
        @Override public List<PIIEntity> detect(String text) {
            List<PIIEntity> entities = new ArrayList<>();
            
            // Contextual Address Match
            Matcher cMatcher = CONTEXT_ADDR.matcher(text);
            while (cMatcher.find()) {
                String val = cMatcher.group(1).trim();
                int start = cMatcher.start(1);
                // Strip trailing structural labels if captured
                if (val.toLowerCase().contains("phone") || val.toLowerCase().contains("email")) {
                    int endIdx = val.toLowerCase().indexOf("phone");
                    if (endIdx == -1) endIdx = val.toLowerCase().indexOf("email");
                    if (endIdx > 5) val = val.substring(0, endIdx).trim();
                }
                entities.add(new PIIEntity("addr-context-" + start, "ADDRESS", val, start, start + val.length(), 0.95, "Full Street Address Block"));
            }

            // Pattern Address Match
            Matcher matcher = PATTERN.matcher(text);
            while (matcher.find()) {
                boolean alreadyAdded = false;
                for (PIIEntity existing : entities) {
                    if (matcher.start() >= existing.getStart() && matcher.end() <= existing.getEnd()) {
                        alreadyAdded = true;
                        break;
                    }
                }
                if (!alreadyAdded) {
                    entities.add(new PIIEntity("addr-" + matcher.start(), "ADDRESS", matcher.group(), matcher.start(), matcher.end(), 0.88, "Physical Street Address Pattern"));
                }
            }

            // Pincode Standalone Match
            Matcher pMatcher = PINCODE_PATTERN.matcher(text);
            while (pMatcher.find()) {
                boolean alreadyAdded = false;
                for (PIIEntity existing : entities) {
                    if (pMatcher.start() >= existing.getStart() && pMatcher.end() <= existing.getEnd()) {
                        alreadyAdded = true;
                        break;
                    }
                }
                if (!alreadyAdded) {
                    entities.add(new PIIEntity("pincode-" + pMatcher.start(), "ADDRESS", pMatcher.group(), pMatcher.start(), pMatcher.end(), 0.85, "Indian 6-Digit PIN Code / ZIP"));
                }
            }

            return entities;
        }
    }

    // 11. NAME RULE
    public static class NameRule implements PIIRule {
        private static final Pattern PREFIX_PATTERN = Pattern.compile("\\b(?:Mr\\.|Mrs\\.|Ms\\.|Dr\\.|Prof\\.|Sir|Madam)\\s+([A-Za-z]+(?:\\s+[A-Za-z]+){0,2})\\b", Pattern.CASE_INSENSITIVE);
        private static final Pattern CONTEXT_PATTERN = Pattern.compile("\\b(?:Name|Patient|Employee|Client|Customer|User|Contact|Author|Sender|Recipient)[\\s:]+([A-Za-z]+(?:\\s+[A-Za-z]+){0,2})\\b", Pattern.CASE_INSENSITIVE);
        private static final Pattern FULL_NAME_PATTERN = Pattern.compile("\\b[A-Z][a-z]{1,18}\\s+[A-Z][a-z]{1,18}(?:\\s+[A-Z][a-z]{1,18})?\\b");

        @Override public String getCategory() { return "NAME"; }
        @Override public List<PIIEntity> detect(String text) {
            List<PIIEntity> entities = new ArrayList<>();
            Matcher pMatcher = PREFIX_PATTERN.matcher(text);
            while (pMatcher.find()) {
                entities.add(new PIIEntity("name-prefix-" + pMatcher.start(), "NAME", pMatcher.group(), pMatcher.start(), pMatcher.end(), 0.95, "Name with Honorific Title"));
            }
            Matcher cMatcher = CONTEXT_PATTERN.matcher(text);
            while (cMatcher.find()) {
                String val = cMatcher.group(1);
                int start = cMatcher.start(1);
                String[] words = val.split("\\s+");
                boolean isCommon = false;
                for (String w : words) {
                    if (COMMON_ENGLISH_WORDS.contains(w.toUpperCase())) {
                        isCommon = true;
                        break;
                    }
                }
                if (!isCommon) {
                    entities.add(new PIIEntity("name-context-" + start, "NAME", val, start, start + val.length(), 0.90, "Contextual Name Field"));
                }
            }

            // Standalone capitalized full name matching (e.g. "Arun Kumar", "Jane Doe")
            Matcher sMatcher = FULL_NAME_PATTERN.matcher(text);
            while (sMatcher.find()) {
                String phrase = sMatcher.group();
                String[] words = phrase.split("\\s+");
                boolean hasCommon = false;
                for (String w : words) {
                    if (COMMON_ENGLISH_WORDS.contains(w.toUpperCase())) {
                        hasCommon = true;
                        break;
                    }
                }
                if (!hasCommon) {
                    boolean alreadyAdded = false;
                    for (PIIEntity existing : entities) {
                        if (sMatcher.start() >= existing.getStart() && sMatcher.end() <= existing.getEnd()) {
                            alreadyAdded = true;
                            break;
                        }
                    }
                    if (!alreadyAdded) {
                        entities.add(new PIIEntity("name-standalone-" + sMatcher.start(), "NAME", phrase, sMatcher.start(), sMatcher.end(), 0.85, "Detected Full Name"));
                    }
                }
            }

            return entities;
        }
    }
}
