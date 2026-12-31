namespace Org.BouncyCastle.Crypto.Prng.Drbg;

using Org.BouncyCastle.Sharpen;
using IDigest = Org.BouncyCastle.Crypto.IDigest;
using IMac = Org.BouncyCastle.Crypto.IMac;
using Integers = Org.BouncyCastle.Utilities.Integers;

internal partial class Utils {
	internal static readonly Hashtable<object, object> maxSecurityStrengths;

	internal static int GetMaxSecurityStrength(IDigest d) {
		return ((int?)maxSecurityStrengths.Get(d.AlgorithmName)).IntValue();
	}

	internal static int GetMaxSecurityStrength(IMac m) {
		string name = m.AlgorithmName;
		return ((int?)maxSecurityStrengths.Get(name.SubstringTo(0, name.IndexOfOrdinal("/")))).IntValue();
	}

	/// <summary>Used by both Dual EC and Hash.</summary>
	internal static byte[] Hash_df(IDigest digest, byte[] seedMaterial, int seedLength) {
		// 1. temp = the Null string.
		// 2. .
		// 3. counter = an 8-bit binary value representing the integer "1".
		// 4. For i = 1 to len do
		// Comment : In step 4.1, no_of_bits_to_return
		// is used as a 32-bit string.
		// 4.1 temp = temp || Hash (counter || no_of_bits_to_return ||
		// input_string).
		// 4.2 counter = counter + 1.
		// 5. requested_bits = Leftmost (no_of_bits_to_return) of temp.
		// 6. Return SUCCESS and requested_bits.
		byte[] temp = new byte[(seedLength + 7) / 8];
		int len = temp.Length / digest.GetDigestSize();
		int counter = 1;
		byte[] dig = new byte[digest.GetDigestSize()];
		for (int i = 0; i <= len; i++) {
			digest.Update((byte)counter);
			digest.Update((byte)(seedLength >> 24));
			digest.Update((byte)(seedLength >> 16));
			digest.Update((byte)(seedLength >> 8));
			digest.Update((byte)seedLength);
			digest.BlockUpdate(seedMaterial, 0, seedMaterial.Length);
			digest.DoFinal(dig, 0);
			int bytesToCopy = ((temp.Length - i * dig.Length) > dig.Length) ? dig.Length : (temp.Length - i * dig.Length);
			JavaSystem.Arraycopy(dig, 0, temp, i * dig.Length, bytesToCopy);
			counter++;
		}
		// do a left shift to get rid of excess bits.
		if (seedLength % 8 != 0) {
			int shift = 8 - (seedLength % 8);
			int carry = 0;
			for (int i = 0; i != temp.Length; i++) {
				int b = temp[i] & 0xff;
				temp[i] = (byte)((b >>> shift) | (carry << (8 - shift)));
				carry = b;
			}
		}
		return temp;
	}

	internal static bool IsTooLarge(byte[] bytes, int maxBytes) {
		return bytes != null && bytes.Length > maxBytes;
	}

	static Utils() {
		maxSecurityStrengths = new Hashtable<object, object>();
		{
			maxSecurityStrengths.Put("SHA-1", Integers.ValueOf(128));
			maxSecurityStrengths.Put("SHA-224", Integers.ValueOf(192));
			maxSecurityStrengths.Put("SHA-256", Integers.ValueOf(256));
			maxSecurityStrengths.Put("SHA-384", Integers.ValueOf(256));
			maxSecurityStrengths.Put("SHA-512", Integers.ValueOf(256));
			maxSecurityStrengths.Put("SHA-512/224", Integers.ValueOf(192));
			maxSecurityStrengths.Put("SHA-512/256", Integers.ValueOf(256));
		}
	}
}
