namespace Org.BouncyCastle.Crypto.Generators;

using Org.BouncyCastle.Sharpen;
using ICipherParameters = Org.BouncyCastle.Crypto.ICipherParameters;
using IDigest = Org.BouncyCastle.Crypto.IDigest;
using KeyParameter = Org.BouncyCastle.Crypto.Parameters.KeyParameter;
using ParametersWithIV = Org.BouncyCastle.Crypto.Parameters.ParametersWithIV;
using PbeParametersGenerator = Org.BouncyCastle.Crypto.PbeParametersGenerator;

/// <summary>
/// Generator for PBE derived keys and ivs as defined by PKCS 5 V2.0 Scheme 1.
/// Note this generator is limited to the size of the hash produced by the
/// digest used to drive it.
/// </summary>
/// <remarks>
/// The document this implementation is based on can be found at
///
/// RSA's PKCS5 Page
/// </remarks>
public partial class Pkcs5S1ParametersGenerator : PbeParametersGenerator {
	private IDigest digest;

	/// <summary>Construct a PKCS 5 Scheme 1 Parameters generator.</summary>
	/// <param name="digest">the digest to be used as the source of derived keys.</param>
	public Pkcs5S1ParametersGenerator(IDigest digest) {
		this.digest = digest;
	}

	/// <summary>the derived key function, the ith hash of the password and the salt.</summary>
	private byte[] GenerateDerivedKey() {
		byte[] digestBytes = new byte[digest.GetDigestSize()];
		digest.BlockUpdate(mPassword, 0, mPassword.Length);
		digest.BlockUpdate(mSalt, 0, mSalt.Length);
		digest.DoFinal(digestBytes, 0);
		for (int i = 1; i < mIterationCount; i++) {
			digest.BlockUpdate(digestBytes, 0, digestBytes.Length);
			digest.DoFinal(digestBytes, 0);
		}
		return digestBytes;
	}

	/// <summary>
	/// Generate a key parameter derived from the password, salt, and iteration
	/// count we are currently initialised with.
	/// </summary>
	/// <param name="keySize">the size of the key we want (in bits)</param>
	/// <returns>a KeyParameter object.</returns>
	/// <remarks>Throws <c>IllegalArgumentException</c> if the key length larger than the base hash size.</remarks>
	public override ICipherParameters GenerateDerivedParameters(int keySize) {
		keySize = keySize / 8;
		if (keySize > digest.GetDigestSize()) {
			throw new System.ArgumentException("Can't generate a derived key " + keySize + " bytes long.");
		}
		byte[] dKey = GenerateDerivedKey();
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
	/// <remarks>
	/// Throws <c>IllegalArgumentException</c> if keySize + ivSize is larger than the base hash size.
	/// </remarks>
	public override ICipherParameters GenerateDerivedParameters(int keySize, int ivSize) {
		keySize = keySize / 8;
		ivSize = ivSize / 8;
		if ((keySize + ivSize) > digest.GetDigestSize()) {
			throw new System.ArgumentException("Can't generate a derived key " + (keySize + ivSize) + " bytes long.");
		}
		byte[] dKey = GenerateDerivedKey();
		return new ParametersWithIV(new KeyParameter(dKey, 0, keySize), dKey, keySize, ivSize);
	}

	/// <summary>
	/// Generate a key parameter for use with a MAC derived from the password,
	/// salt, and iteration count we are currently initialised with.
	/// </summary>
	/// <param name="keySize">the size of the key we want (in bits)</param>
	/// <returns>a KeyParameter object.</returns>
	/// <remarks>Throws <c>IllegalArgumentException</c> if the key length larger than the base hash size.</remarks>
	public override ICipherParameters GenerateDerivedMacParameters(int keySize) {
		return GenerateDerivedParameters(keySize);
	}
}
