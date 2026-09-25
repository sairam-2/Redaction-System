package com.redaction.model;

import java.util.LinkedHashMap;
import java.util.Map;

/**
 * Represents the raw form data entered by a user (biodata / application form).
 * This holds ORIGINAL unprotected values.
 */
public class SecureForm {
    private String fullName;
    private String dateOfBirth;
    private String gender;
    private String phone;
    private String alternatePhone;
    private String email;
    private String address;
    private String city;
    private String state;
    private String pincode;
    private String aadhaarNumber;
    private String panNumber;
    private String bankAccountNumber;
    private String ifscCode;
    private String emergencyContact;
    private String resumeText;

    public SecureForm() {}

    // Getters and Setters
    public String getFullName() { return fullName; }
    public void setFullName(String fullName) { this.fullName = fullName; }

    public String getDateOfBirth() { return dateOfBirth; }
    public void setDateOfBirth(String dateOfBirth) { this.dateOfBirth = dateOfBirth; }

    public String getGender() { return gender; }
    public void setGender(String gender) { this.gender = gender; }

    public String getPhone() { return phone; }
    public void setPhone(String phone) { this.phone = phone; }

    public String getAlternatePhone() { return alternatePhone; }
    public void setAlternatePhone(String alternatePhone) { this.alternatePhone = alternatePhone; }

    public String getEmail() { return email; }
    public void setEmail(String email) { this.email = email; }

    public String getAddress() { return address; }
    public void setAddress(String address) { this.address = address; }

    public String getCity() { return city; }
    public void setCity(String city) { this.city = city; }

    public String getState() { return state; }
    public void setState(String state) { this.state = state; }

    public String getPincode() { return pincode; }
    public void setPincode(String pincode) { this.pincode = pincode; }

    public String getAadhaarNumber() { return aadhaarNumber; }
    public void setAadhaarNumber(String aadhaarNumber) { this.aadhaarNumber = aadhaarNumber; }

    public String getPanNumber() { return panNumber; }
    public void setPanNumber(String panNumber) { this.panNumber = panNumber; }

    public String getBankAccountNumber() { return bankAccountNumber; }
    public void setBankAccountNumber(String bankAccountNumber) { this.bankAccountNumber = bankAccountNumber; }

    public String getIfscCode() { return ifscCode; }
    public void setIfscCode(String ifscCode) { this.ifscCode = ifscCode; }

    public String getEmergencyContact() { return emergencyContact; }
    public void setEmergencyContact(String emergencyContact) { this.emergencyContact = emergencyContact; }

    public String getResumeText() { return resumeText; }
    public void setResumeText(String resumeText) { this.resumeText = resumeText; }

    /**
     * Converts the form into a field map for scanning.
     * Keys are field display names, values are the entered data.
     */
    public Map<String, String> toFieldMap() {
        Map<String, String> fields = new LinkedHashMap<>();
        putIfNotEmpty(fields, "Full Name", fullName);
        putIfNotEmpty(fields, "Date of Birth", dateOfBirth);
        putIfNotEmpty(fields, "Gender", gender);
        putIfNotEmpty(fields, "Phone Number", phone);
        putIfNotEmpty(fields, "Alternate Phone", alternatePhone);
        putIfNotEmpty(fields, "Email", email);
        putIfNotEmpty(fields, "Address", address);
        putIfNotEmpty(fields, "City", city);
        putIfNotEmpty(fields, "State", state);
        putIfNotEmpty(fields, "Pincode", pincode);
        putIfNotEmpty(fields, "Aadhaar Number", aadhaarNumber);
        putIfNotEmpty(fields, "PAN Number", panNumber);
        putIfNotEmpty(fields, "Bank Account Number", bankAccountNumber);
        putIfNotEmpty(fields, "IFSC Code", ifscCode);
        putIfNotEmpty(fields, "Emergency Contact", emergencyContact);
        putIfNotEmpty(fields, "Resume / Bio-data", resumeText);
        return fields;
    }

    private void putIfNotEmpty(Map<String, String> map, String key, String value) {
        if (value != null && !value.trim().isEmpty()) {
            map.put(key, value.trim());
        }
    }
}
