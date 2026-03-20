package com.sgg.java.array;

public class TwoDimensionArray {
    public static void main(String[] args) {
        int[][] ints = new int[][] { { 1, 2, 3 }, { 4, 5, 6 } };
        System.out.println("ints length: " + ints.length);
        for (int i = 0; i < ints.length; i++) {
            for (int j = 0; j < ints[i].length; j++) {
                System.out.print(ints[i][j] + "\t");
            }
        }
    }
}