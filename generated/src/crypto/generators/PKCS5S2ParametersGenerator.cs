namespace Org.BouncyCastle.Crypto.Generators;

using Org.BouncyCastle.Sharpen;
using DigestFactory = Org.BouncyCastle.Crypto.Utilities.DigestFactory;
using HMac = Org.BouncyCastle.Crypto.Macs.HMac;
using ICipherParameters = Org.BouncyCastle.Crypto.ICipherParameters;
using IDigest = Org.BouncyCastle.Crypto.IDigest;
using IMac = Org.BouncyCastle.Crypto.IMac;
using KeyParameter = Org.BouncyCastle.Crypto.Parameters.KeyParameter;
using ParametersWithIV = Org.BouncyCastle.Crypto.Parameters.ParametersWithIV;
using PbeParametersGenerator = Org.BouncyCastle.Crypto.PbeParametersGenerator;

/// <summary>
/// Generator for PBE derived keys and ivs as defined by PKCS 5 V2.0 Scheme 2.
/// This generator uses a SHA-1 HMac as the calculation function.
/// </summary>
/// <remarks>
/// The document this implementation is based on can be found at
///
/// RSA's PKCS5 Page
/// </remarks>
public partial class Pkcs5S2ParametersGenerator : PbeParametersGenerator {
	private IMac hMac;

	private byte[] state;

	/// <summary>construct a PKCS5 Scheme 2 Parameters generator.</summary>
	public Pkcs5S2ParametersGenerator() : this(DigestFactory.CreateSHA1()) {
	}

	public Pkcs5S2ParametersGenerator(IDigest digest) {
		hMac = new HMac(digest);
		state = new byte[hMac.GetMacSize()];
	}

	private void F(byte[] S, int c, byte[] iBuf, byte[] @out, int outOff) {
		if (c == 0) {
			throw new System.ArgumentException("iteration count must be at least 1.");
		}
		if (S != null) {
			hMac.BlockUpdate(S, 0, S.Length);
		}
		hMac.BlockUpdate(iBuf, 0, iBuf.Length);
		hMac.DoFinal(state, 0);
		JavaSystem.Arraycopy(state, 0, @out, outOff, state.Length);
		for (int count = 1; count < c; count++) {
			hMac.BlockUpdate(state, 0, state.Length);
			hMac.DoFinal(state, 0);
			for (int j = 0; j != state.Length; j++) {
				@out[outOff + j] ^= state[j];
			}
		}
	}

	private byte[] GenerateDerivedKey(int dkLen) {
		int hLen = hMac.GetMacSize();
		int l = (dkLen + hLen - 1) / hLen;
		byte[] iBuf = new byte[4];
		byte[] outBytes = new byte[l * hLen];
		int outPos = 0;
		ICipherParameters param = new KeyParameter(mPassword);
		hMac.Init(param);
		for (int i = 1; i <= l; i++) {
			// Increment the value in 'iBuf'
			int pos = 3;
			while (++iBuf[pos] == 0) {
				--pos;
			}
			F(mSalt, mIterationCount, iBuf, outBytes, outPos);
			outPos += hLen;
		}
		return outBytes;
	}

	/// <summary>
	/// Generate a key parameter derived from the password, salt, and iteration
	/// count we are currently initialised with.
	/// </summary>
	/// <param name="keySize">the size of the key we want (in bits)</param>
	/// <returns>a KeyParameter object.</returns>
	public override ICipherParameters GenerateDerivedParameters(int keySize) {
		keySize = keySize / 8;
		byte[] dKey = GenerateDerivedKey(keySize);
		return new KeyParameter(dKey, 0, keySize);
	}

	/// <summary>
	/// Generate a key with initialisation vector parameter derived from
	/// the password, salt, and iteration count we are currently initialised
	/// with.
	/// </summary>
	/// <param name="keySize">the size of the key we want (in bits)</param>
	/// <param name="ivSize">the size of the iv we want (in bits)</param>
	/// <returns>a ParametersWithIV object.</returns>
	public override ICipherParameters GenerateDerivedParameters(int keySize, int ivSize) {
		keySize = keySize / 8;
		ivSize = ivSize / 8;
		byte[] dKey = GenerateDerivedKey(keySize + ivSize);
		return new ParametersWithIV(new KeyParameter(dKey, 0, keySize), dKey, keySize, ivSize);
	}

	/// <summary>
	/// Generate a key parameter for use with a MAC derived from the password,
	/// salt, and iteration count we are currently initialised with.
	/// </summary>
	/// <param name="keySize">the size of the key we want (in bits)</param>
	/// <returns>a KeyParameter object.</returns>
	public override ICipherParameters GenerateDerivedMacParameters(int keySize) {
		return GenerateDerivedParameters(keySize);
	}
}
