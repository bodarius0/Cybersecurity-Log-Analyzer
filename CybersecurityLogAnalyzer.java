import java.io.*;
import java.util.*;
import javax.swing.*;
import java.awt.*;

public class CybersecurityLogAnalyzer
{
    static JTextField txtFile, txtThreshold;
    static JComboBox<String> cboStatus;
    static JCheckBox chkAlerts;
    static JTextArea txtReport;
    static String sReport = "";

    public static void main(String psArgs[])
    {
        SwingUtilities.invokeLater(CybersecurityLogAnalyzer::fvCreateGUI);
    }

    public static void fvCreateGUI()
    {
        JFrame frmMain = new JFrame("Cybersecurity Log Analyzer");
        JPanel pnlInput = new JPanel(new GridLayout(0, 2, 8, 8));
        txtFile = new JTextField("C:/Users/#######/Documents/ip address.txt");
        txtThreshold = new JTextField("3");
        cboStatus = new JComboBox<String>(new String[] {"ALL", "SUCCESS", "FAILED"});
        chkAlerts = new JCheckBox("Show alerts only");
        JButton btnAnalyze = new JButton("Analyze Logs");
        JButton btnExport = new JButton("Export Report");
        txtReport = new JTextArea(20, 55);
        txtReport.setEditable(false);
        pnlInput.add(new JLabel("Log file path"));
        pnlInput.add(txtFile);
        pnlInput.add(new JLabel("Failed-login threshold (1-100)"));
        pnlInput.add(txtThreshold);
        pnlInput.add(new JLabel("Display login status"));
        pnlInput.add(cboStatus);
        pnlInput.add(chkAlerts);
        pnlInput.add(btnAnalyze);
        pnlInput.add(btnExport);
        btnAnalyze.addActionListener(e -> fvAnalyze());
        btnExport.addActionListener(e -> fvExport());
        frmMain.add(pnlInput, BorderLayout.NORTH);
        frmMain.add(new JScrollPane(txtReport), BorderLayout.CENTER);
        frmMain.setDefaultCloseOperation(JFrame.EXIT_ON_CLOSE);
        frmMain.pack();
        frmMain.setLocationRelativeTo(null);
        frmMain.setVisible(true);
    }

    public static int fiValidateInput()
    {
        if (txtFile.getText().trim().isEmpty() == true)
        {
            throw new IllegalArgumentException("Enter a file path.");
        }
        int iThreshold = Integer.parseInt(txtThreshold.getText().trim());
        if (iThreshold < 1 || iThreshold > 100)
        {
            throw new IllegalArgumentException("Threshold must be 1 through 100.");
        }
        return iThreshold;
    }

    public static ArrayList<String> fasReadFile(String psFQFN) throws FileNotFoundException
    {
        ArrayList<String> asLogs = new ArrayList<String>();
        Scanner ifsInput = new Scanner(new File(psFQFN));
        String sLine;
        while (ifsInput.hasNextLine() == true)
        {
            sLine = ifsInput.nextLine();
            asLogs.add(sLine);
        }
        ifsInput.close();
        return asLogs;
    }

    public static boolean fbValidLog(String psLine)
    {
        String asParts[] = psLine.trim().split("\\s+");
        if (asParts.length != 2) return false;
        if (!asParts[0].equals("SUCCESS") && !asParts[0].equals("FAILED")) return false;
        String asOctets[] = asParts[1].split("\\.", -1);
        if (asOctets.length != 4) return false;
        for (String sOctet : asOctets)
        {
            if (!sOctet.matches("[0-9]{1,3}")) return false;
            if (Integer.parseInt(sOctet) > 255) return false;
        }
        return true;
    }

    public static int fiCountFailed(ArrayList<String> pasIPs, String psIP, int piStart, int piEnd)
    {
        if (piStart >= piEnd) return 0;
        if (piEnd - piStart == 1)
        {
            if (pasIPs.get(piStart).equals(psIP)) return 1;
            return 0;
        }
        int iMid = piStart + (piEnd - piStart) / 2;
        return fiCountFailed(pasIPs, psIP, piStart, iMid)
             + fiCountFailed(pasIPs, psIP, iMid, piEnd);
    }

    public static String fsBuildReport(ArrayList<String> pasLogs, int piThreshold, String psStatus, boolean pbAlerts)
    {
        ArrayList<String> asFailed = new ArrayList<String>();
        Set<String> setIPs = new TreeSet<String>();
        int iSuccess = 0, iInvalid = 0;
        StringBuilder sbDetails = new StringBuilder();
        for (String sLine : pasLogs)
        {
            if (fbValidLog(sLine) == false)
            {
                iInvalid++;
                continue;
            }
            String asParts[] = sLine.trim().split("\\s+");
            if (asParts[0].equals("SUCCESS")) iSuccess++;
            else
            {
                asFailed.add(asParts[1]);
                setIPs.add(asParts[1]);
            }
            if (pbAlerts == false && (psStatus.equals("ALL") || psStatus.equals(asParts[0])))
                sbDetails.append(sLine).append("\n");
        }
        String sResult = "SECURITY REPORT\n====================\n";
        sResult += "Total entries: " + pasLogs.size() + "\n";
        sResult += "Successful: " + iSuccess + "\nFailed: " + asFailed.size();
        sResult += "\nInvalid entries: " + iInvalid + "\n\nSECURITY ALERTS\n";
        int iAlerts = 0;
        for (String sIP : setIPs)
        {
            int iCount = fiCountFailed(asFailed, sIP, 0, asFailed.size());
            if (iCount >= piThreshold)
            {
                sResult += sIP + " - " + iCount + " failed attempts\n";
                iAlerts++;
            }
        }
        if (iAlerts == 0) sResult += "No alerts at this threshold.\n";
        if (pbAlerts == false) sResult += "\nFILTERED LOGS\n" + sbDetails.toString();
        return sResult;
    }

    public static void fvAnalyze()
    {
        sReport = "";
        try
        {
            int iThreshold = fiValidateInput();
            ArrayList<String> asLogs = fasReadFile(txtFile.getText().trim());
            sReport = fsBuildReport(asLogs, iThreshold, (String)cboStatus.getSelectedItem(), chkAlerts.isSelected());
            txtReport.setText(sReport);
        }
        catch (FileNotFoundException objMsg)
        {
            txtReport.setText("Error: File not found.");
        }
        catch (NumberFormatException objMsg)
        {
            txtReport.setText("Enter a whole number for the threshold.");
        }
        catch (IllegalArgumentException objMsg)
        {
            txtReport.setText(objMsg.getMessage());
        }
    }

    public static void fvWriteFile(String psFQFN, String psText) throws IOException
    {
        PrintStream ofsOutput = new PrintStream(new File(psFQFN));
        ofsOutput.print(psText);
        boolean bError = ofsOutput.checkError();
        ofsOutput.close();
        if (bError == true) throw new IOException("File output error.");
    }

    public static void fvExport()
    {
        if (sReport.isEmpty() == true)
        {
            JOptionPane.showMessageDialog(null, "Analyze logs first.");
            return;
        }
        try
        {
            fvWriteFile("C:/home/SecurityReport.txt", sReport);
            JOptionPane.showMessageDialog(null, "Saved SecurityReport.txt");
        }
        catch (IOException objMsg)
        {
            JOptionPane.showMessageDialog(null, "File output error.");
        }
    }
}
