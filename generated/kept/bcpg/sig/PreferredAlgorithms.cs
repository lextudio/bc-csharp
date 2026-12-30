namespace Org.BouncyCastle.Bcpg.Sig
{
    partial class PreferredAlgorithms
    {
        private static int[] DataToPrefs(byte[] data)
        {
            int[] prefs = new int[data.Length];
            for (int i = 0; i < prefs.Length; ++i)
            {
                prefs[i] = data[i];
            }
            return prefs;
        }

        private static byte[] PrefsToData(int[] prefs)
        {
            byte[] data = new byte[prefs.Length];
            for (int i = 0; i < prefs.Length; ++i)
            {
                data[i] = (byte)prefs[i];
            }
            return data;
        }
    }
}
