namespace Org.BouncyCastle.Crypto.Prng;

using Org.BouncyCastle.Sharpen;
using IEntropySource = Org.BouncyCastle.Crypto.IEntropySource;

/*
 * Utility methods for making use of EntropySources.
 */
public partial class EntropyUtilities {
	/*
	 * Generate numBytes worth of entropy from the passed in entropy source.
	 *
	 * @param entropySource the entropy source to request the data from.
	 * @param numBytes the number of bytes of entropy requested.
	 * @return a byte array populated with the random data.
	 */
	public static byte[] GenerateSeed(IEntropySource entropySource, int numBytes) {
		byte[] bytes = new byte[numBytes];
		if (numBytes * 8 <= entropySource.EntropySize) {
			byte[] ent = entropySource.GetEntropy();
			JavaSystem.Arraycopy(ent, 0, bytes, 0, bytes.Length);
		}
		else {
			int entSize = entropySource.EntropySize / 8;
			for (int i = 0; i < bytes.Length; i += entSize) {
				byte[] ent = entropySource.GetEntropy();
				if (ent.Length <= bytes.Length - i) {
					JavaSystem.Arraycopy(ent, 0, bytes, i, ent.Length);
				}
				else {
					JavaSystem.Arraycopy(ent, 0, bytes, i, bytes.Length - i);
				}
			}
		}
		return bytes;
	}
}
