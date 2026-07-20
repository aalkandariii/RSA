import java.awt.BasicStroke;
import java.awt.Color;
import java.awt.Font;
import java.awt.Graphics2D;
import java.awt.RenderingHints;
import java.awt.image.BufferedImage;
import java.io.File;
import java.math.BigInteger;
import java.security.SecureRandom;
import javax.imageio.ImageIO;


    public class Algo {

        //  RSA segment


        static BigInteger n, e, d;

        //  computes m^e mod n
        static BigInteger power(BigInteger m, BigInteger e, BigInteger n) {
            BigInteger result = BigInteger.ONE;
            BigInteger base = m.mod(n);
            while (e.signum() > 0) {
                if (e.testBit(0)) result = result.multiply(base).mod(n);
                base = base.multiply(base).mod(n);
                e = e.shiftRight(1);
            }
            return result;
        }

        static void makeKeys(int bits) {
            SecureRandom rnd = new SecureRandom();
            BigInteger p = BigInteger.probablePrime(bits / 2, rnd);
            BigInteger q = BigInteger.probablePrime(bits / 2, rnd);
            n = p.multiply(q);
            BigInteger phi = p.subtract(BigInteger.ONE).multiply(q.subtract(BigInteger.ONE));
            e = BigInteger.valueOf(65537);
            d = e.modInverse(phi);
        }

        static BigInteger rsaEncrypt(BigInteger m) { return power(m, e, n); }  // c = m^e mod n
        static BigInteger rsaDecrypt(BigInteger c) { return power(c, d, n); }  // m = c^d mod n

        // Exponential (naive) version: repeated multiplication

        static BigInteger slowPower(BigInteger m, BigInteger e, BigInteger n) {
            long times = e.longValueExact();
            BigInteger result = BigInteger.ONE;
            for (long i = 0; i < times; i++) {
                result = result.multiply(m).mod(n);
            }
            return result;
        }

        static BigInteger rsaEncryptSlow(BigInteger m, BigInteger exponent) { return slowPower(m, exponent, n); }

        static BigInteger rsaEncryptFast(BigInteger m, BigInteger exponent) { return power(m, exponent, n); }

        // ============ text <-> number for RSA ============
        static BigInteger textToNumber(String s) {
            return new BigInteger(1, s.getBytes(java.nio.charset.StandardCharsets.UTF_8));
        }

        static String numberToText(BigInteger x) {
            return new String(x.toByteArray(), java.nio.charset.StandardCharsets.UTF_8); //Unicode transform format
        }

        static final int MIN_REPEATS = 5;
        static final int MAX_REPEATS = 100;
        static final double BUDGET_MS = 200;


        static double timeMs(Runnable r) {
            System.gc();                                   // take out the trash

            long t0 = System.nanoTime();
            r.run();
            double trialMs = (System.nanoTime() - t0) / 1e6;
            int batch = trialMs < 0.05 ? (int) Math.ceil(0.5 / Math.max(trialMs, 0.0001)) : 1;

            int repeats = (int) Math.max(MIN_REPEATS, Math.min(MAX_REPEATS, BUDGET_MS / Math.max(trialMs * batch, 0.0001)));

            double[] samples = new double[repeats];
            for (int i = 0; i < repeats; i++) {
                long s = System.nanoTime();
                for (int b = 0; b < batch; b++) r.run();
                samples[i] = (System.nanoTime() - s) / 1e6 / batch;   // per-run time
            }
            java.util.Arrays.sort(samples);
            return samples[repeats / 2];
        }


        static void interactive() {
            java.util.Scanner in = new java.util.Scanner(System.in);
            System.out.println("=== RSA playground ===");
            while (true) {
                System.out.println("\n1) Generate RSA keys (choose size)");
                System.out.println("2) Show RSA keys");
                System.out.println("3) RSA encrypt a message");
                System.out.println("4) RSA decrypt a ciphertext");
                System.out.println("5) Run speed benchmark + chart");
                System.out.println("6) Exit");
                System.out.print("> ");
                String choice = in.nextLine().trim();

                switch (choice) {
                    case "1" -> {
                        System.out.print("Key size in bits (e.g. 512, 1024, 2048): ");
                        try {
                            int bits = Integer.parseInt(in.nextLine().trim());
                            if (bits < 64) { System.out.println("Too small - use at least 64 bits."); break; }
                            makeKeys(bits);
                            System.out.println("Generated " + bits + "-bit RSA keys.");
                        } catch (NumberFormatException ex) { System.out.println("Not a number."); }
                    }
                    case "2" -> {
                        if (n == null) { System.out.println("No keys yet - use option 1."); break; }
                        System.out.println("n (modulus, " + n.bitLength() + " bits) = " + n);
                        System.out.println("e (public exponent)  = " + e);
                        System.out.println("d (private exponent) = " + d);
                    }
                    case "3" -> {
                        if (n == null) { System.out.println("No keys yet - use option 1."); break; }
                        System.out.print("Message to encrypt: ");
                        BigInteger m = textToNumber(in.nextLine());
                        if (m.compareTo(n) >= 0) {
                            System.out.println("Message too long for this key (max ~" + ((n.bitLength() - 1) / 8)
                                    + " characters). Use a bigger key or a shorter message.");
                            break;
                        }
                        System.out.println("Ciphertext (copy this number):");
                        System.out.println(rsaEncrypt(m));
                    }
                    case "4" -> {
                        if (n == null) { System.out.println("No keys yet - use option 1."); break; }
                        System.out.print("Paste ciphertext number: ");
                        try {
                            BigInteger c = new BigInteger(in.nextLine().trim()); // the pasted number
                            BigInteger m = rsaDecrypt(c);                        // m = c^d mod n
                            System.out.println("Decrypted text: " + numberToText(m));
                        } catch (Exception ex) { System.out.println("Invalid ciphertext for these keys."); }
                    }
                    case "5" -> {
                        try { benchmark(); } catch (Exception ex) { System.out.println("Benchmark failed: " + ex); }
                    }
                    case "6" -> { System.out.println("Bye!"); return; }
                    default -> System.out.println("Pick 1-6.");
                }
            }
        }

        public static void main(String[] args) throws Exception {

            if (args.length > 0 && args[0].equalsIgnoreCase("bench")) benchmark();
            else interactive();
        }

        // ============ benchmark: slow (exponential) vs fast RSA encryption ============
        static void benchmark() throws Exception {
            if (n == null) makeKeys(512);
            SecureRandom rnd = new SecureRandom();
            BigInteger msg = textToNumber("benchmark message");

            for (int i = 0; i < 500; i++) { rsaEncryptFast(msg, BigInteger.valueOf(999)); rsaEncryptSlow(msg, BigInteger.valueOf(300)); }

            final int EXPONENTS_PER_K = 8;
            int[] ks = new int[19];
            double[] slowMs = new double[19], slowMin = new double[19], slowMax = new double[19];
            double[] fastMs = new double[19], fastMin = new double[19], fastMax = new double[19];

            for (int i = 0; i < ks.length; i++) {
                int k = i + 2;
                ks[i] = k;

                double sSum = 0, sMin = Double.MAX_VALUE, sMax = 0;
                double fSum = 0, fMin = Double.MAX_VALUE, fMax = 0;
                for (int j = 0; j < EXPONENTS_PER_K; j++) {
                    final BigInteger ex = new BigInteger(k - 1, rnd).setBit(k - 1);  //  random k-bit

                    double s = timeMs(() -> rsaEncryptSlow(msg, ex));
                    double f = timeMs(() -> rsaEncryptFast(msg, ex));
                    sSum += s; sMin = Math.min(sMin, s); sMax = Math.max(sMax, s);
                    fSum += f; fMin = Math.min(fMin, f); fMax = Math.max(fMax, f);
                }
                slowMs[i] = sSum / EXPONENTS_PER_K; slowMin[i] = sMin; slowMax[i] = sMax;
                fastMs[i] = fSum / EXPONENTS_PER_K; fastMin[i] = fMin; fastMax[i] = fMax;

                System.out.printf("k=%2d bits | naive: %10.4f ms | square-and-multiply: %8.4f ms%n", k, slowMs[i], fastMs[i]);
            }

            // results table (input size vs time) for the report
            try (java.io.PrintWriter out = new java.io.PrintWriter("results.csv")) {
                out.println("k_bits,naive_avg_ms,naive_min_ms,naive_max_ms,fast_avg_ms,fast_min_ms,fast_max_ms");
                for (int i = 0; i < ks.length; i++)
                    out.printf("%d,%.6f,%.6f,%.6f,%.6f,%.6f,%.6f%n",
                            ks[i], slowMs[i], slowMin[i], slowMax[i], fastMs[i], fastMin[i], fastMax[i]);
            }
            System.out.println("Saved results.csv and chart.png");

            drawLineChart(ks, slowMs, slowMin, slowMax, fastMs, fastMin, fastMax, "chart.png");
            IshowChart("chart.png");
        }

        static void IshowChart(String file) {
            if (java.awt.GraphicsEnvironment.isHeadless()) return;
            try {
                BufferedImage img = ImageIO.read(new File(file));
                javax.swing.JFrame frame = new javax.swing.JFrame("RSA encryption speed");
                frame.setDefaultCloseOperation(javax.swing.JFrame.DISPOSE_ON_CLOSE);
                frame.add(new javax.swing.JScrollPane(new javax.swing.JLabel(new javax.swing.ImageIcon(img))));
                frame.pack();
                frame.setLocationRelativeTo(null);
                frame.setVisible(true);
            } catch (Exception ex) {
                System.out.println("Could not open window: " + ex.getMessage());
            }
        }

        static void drawLineChart(int[] sizes, double[] slow, double[] slowMin, double[] slowMax,
                                  double[] fast, double[] fastMin, double[] fastMax, String file) throws Exception {
            int W = 1400, H = 750;
            int left = 90, right = 40, top = 40, bottom = 90;
            int plotW = W - left - right, plotH = H - top - bottom;

            BufferedImage img = new BufferedImage(W, H, BufferedImage.TYPE_INT_RGB);
            Graphics2D g = img.createGraphics();
            g.setRenderingHint(RenderingHints.KEY_ANTIALIASING, RenderingHints.VALUE_ANTIALIAS_ON);
            g.setRenderingHint(RenderingHints.KEY_TEXT_ANTIALIASING, RenderingHints.VALUE_TEXT_ANTIALIAS_ON);
            g.setColor(Color.WHITE);
            g.fillRect(0, 0, W, H);

            // log scale bounds from all measurements
            double minV = Double.MAX_VALUE, maxV = 0;
            for (int i = 0; i < sizes.length; i++) {
                minV = Math.min(minV, Math.min(slowMin[i], fastMin[i]));
                maxV = Math.max(maxV, Math.max(slowMax[i], fastMax[i]));
            }
            double logMin = Math.floor(Math.log10(minV));
            double logMax = Math.ceil(Math.log10(maxV));

            // y grid + labels (powers of 10)
            g.setFont(new Font("SansSerif", Font.PLAIN, 14));
            for (int p = (int) logMin; p <= (int) logMax; p++) {
                int y = top + (int) (plotH * (1 - (p - logMin) / (logMax - logMin)));
                g.setColor(new Color(230, 230, 230));
                g.drawLine(left, y, left + plotW, y);
                g.setColor(Color.DARK_GRAY);
                String lbl = p >= 0 ? String.valueOf((long) Math.pow(10, p)) : "0." + "0".repeat(-p - 1) + "1";
                g.drawString(lbl, left - g.getFontMetrics().stringWidth(lbl) - 8, y + 5);
            }

            // axes
            g.setColor(Color.BLACK);
            g.setStroke(new BasicStroke(2));
            g.drawLine(left, top, left, top + plotH);
            g.drawLine(left, top + plotH, left + plotW, top + plotH);

            Color RED = new Color(200, 55, 45), BLUE = new Color(35, 110, 170);
            int groupW = plotW / sizes.length;

            final double lMin = logMin, lMax = logMax;
            java.util.function.DoubleToIntFunction toY =
                    v -> top + plotH - (int) (plotH * (Math.log10(v) - lMin) / (lMax - lMin));

            int[] xs = new int[sizes.length], yR = new int[sizes.length], yX = new int[sizes.length];
            for (int i = 0; i < sizes.length; i++) {
                xs[i] = left + i * groupW + groupW / 2;
                yR[i] = toY.applyAsInt(slow[i]);
                yX[i] = toY.applyAsInt(fast[i]);

                g.setColor(Color.BLACK);
                g.setFont(new Font("SansSerif", Font.PLAIN, 14));
                String x = String.valueOf(sizes[i]);
                g.drawString(x, xs[i] - g.getFontMetrics().stringWidth(x) / 2, top + plotH + 22);
            }

            // whiskers: min..max across the different exponents of this bit-length
            g.setStroke(new BasicStroke(1.5f));
            for (int i = 0; i < sizes.length; i++) {
                g.setColor(new Color(200, 55, 45, 130));
                int y1 = toY.applyAsInt(slowMin[i]), y2 = toY.applyAsInt(slowMax[i]);
                g.drawLine(xs[i], y1, xs[i], y2);
                g.drawLine(xs[i] - 4, y1, xs[i] + 4, y1);
                g.drawLine(xs[i] - 4, y2, xs[i] + 4, y2);

                g.setColor(new Color(35, 110, 170, 130));
                int z1 = toY.applyAsInt(fastMin[i]), z2 = toY.applyAsInt(fastMax[i]);
                g.drawLine(xs[i], z1, xs[i], z2);
                g.drawLine(xs[i] - 4, z1, xs[i] + 4, z1);
                g.drawLine(xs[i] - 4, z2, xs[i] + 4, z2);
            }

            // connecting lines
            g.setStroke(new BasicStroke(2.5f, BasicStroke.CAP_ROUND, BasicStroke.JOIN_ROUND));
            g.setColor(RED);
            for (int i = 1; i < sizes.length; i++) g.drawLine(xs[i - 1], yR[i - 1], xs[i], yR[i]);
            g.setColor(BLUE);
            for (int i = 1; i < sizes.length; i++) g.drawLine(xs[i - 1], yX[i - 1], xs[i], yX[i]);

            // markers
            int r = 5;
            for (int i = 0; i < sizes.length; i++) {
                g.setColor(RED);
                g.fillOval(xs[i] - r, yR[i] - r, 2 * r, 2 * r);
                g.setColor(BLUE);
                g.fillRect(xs[i] - r, yX[i] - r, 2 * r, 2 * r);
            }

            // value labels on first and last points
            g.setFont(new Font("SansSerif", Font.PLAIN, 12));
            g.setColor(RED.darker());
            g.drawString(String.format("%.2f ms", slow[sizes.length - 1]), xs[sizes.length - 1] - 55, yR[sizes.length - 1] - 12);
            g.setColor(BLUE.darker());
            g.drawString(String.format("%.4f ms", fast[sizes.length - 1]), xs[sizes.length - 1] - 65, yX[sizes.length - 1] + 25);

            g.setColor(Color.BLACK);
            String xlab = "Scenario: exponent size k (bits)";
            g.setFont(new Font("SansSerif", Font.PLAIN, 16));
            g.drawString(xlab, (W - g.getFontMetrics().stringWidth(xlab)) / 2, H - 25);

            Graphics2D g2 = (Graphics2D) g.create();
            g2.rotate(-Math.PI / 2, 25, H / 2);
            g2.drawString("Time (ms)", 25 - 35, H / 2);
            g2.dispose();

            // legend
            g.setFont(new Font("SansSerif", Font.PLAIN, 16));
            int lx = left + 20, ly = top + 15;
            g.setColor(RED);
            g.setStroke(new BasicStroke(3));
            g.drawLine(lx, ly + 9, lx + 22, ly + 9);
            g.fillOval(lx + 6, ly + 4, 10, 10);
            g.setColor(Color.BLACK);
            g.drawString("\u0398(2^k)  - repeated multiplication", lx + 30, ly + 15);
            g.setColor(BLUE);
            g.drawLine(lx, ly + 37, lx + 22, ly + 37);
            g.fillRect(lx + 6, ly + 32, 10, 10);
            g.setColor(Color.BLACK);
            g.drawString("\u0398(k)  - square-and-multiply", lx + 30, ly + 43);

            g.dispose();
            ImageIO.write(img, "png", new File(file));
        }
    }
