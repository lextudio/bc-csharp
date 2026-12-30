namespace Org.BouncyCastle.Crypto.Signers.Lms;

using Sharpen;
using IDigest = Org.BouncyCastle.Crypto.IDigest;
using LMSigParameters = Org.BouncyCastle.Crypto.Parameters.LMSigParameters;
using LmsParameters = Org.BouncyCastle.Crypto.Parameters.LmsParameters;

internal partial class LmsUtils {
	public static void U32str(int n, IDigest d) {
		d.Update((byte)(n >>> 24));
		d.Update((byte)(n >>> 16));
		d.Update((byte)(n >>> 8));
		d.Update((byte)n);
	}

	public static void U16str(short n, IDigest d) {
		d.Update((byte)(n >>> 8));
		d.Update((byte)n);
	}

	public static void ByteArray(byte[] array, IDigest digest) {
		digest.BlockUpdate(array, 0, array.Length);
	}

	public static void ByteArray(byte[] array, int start, int len, IDigest digest) {
		digest.BlockUpdate(array, start, len);
	}

	public static int CalculateStrength(LmsParameters lmsParameters) {
		if (lmsParameters == null) {
			throw new System.ArgumentNullException(null, "lmsParameters cannot be null");
		}
		LMSigParameters sigParameters = lmsParameters.GetLMSigParam();
		return (1 << sigParameters.GetH()) * sigParameters.GetM();
	}
}
