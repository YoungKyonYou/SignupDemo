package com.example.signindemo.web;
public class SignupVm {
    private final int step;
    private final String nonce;
    public SignupVm(int step, String nonce) { this.step = step; this.nonce = nonce; }
    public int getStep() { return step; }
    public String getNonce() { return nonce; }
}
