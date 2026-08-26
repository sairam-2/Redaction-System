package com.redaction.model;

public class PIIEntity {
    private String id;
    private String category;
    private String text;
    private int start;
    private int end;
    private double confidence;
    private String explanation;
    private boolean ignored;

    public PIIEntity() {}

    public PIIEntity(String id, String category, String text, int start, int end, double confidence, String explanation) {
        this.id = id;
        this.category = category;
        this.text = text;
        this.start = start;
        this.end = end;
        this.confidence = confidence;
        this.explanation = explanation;
        this.ignored = false;
    }

    public String getId() { return id; }
    public void setId(String id) { this.id = id; }

    public String getCategory() { return category; }
    public void setCategory(String category) { this.category = category; }

    public String getText() { return text; }
    public void setText(String text) { this.text = text; }

    public int getStart() { return start; }
    public void setStart(int start) { this.start = start; }

    public int getEnd() { return end; }
    public void setEnd(int end) { this.end = end; }

    public double getConfidence() { return confidence; }
    public void setConfidence(double confidence) { this.confidence = confidence; }

    public String getExplanation() { return explanation; }
    public void setExplanation(String explanation) { this.explanation = explanation; }

    public boolean isIgnored() { return ignored; }
    public void setIgnored(boolean ignored) { this.ignored = ignored; }
}
