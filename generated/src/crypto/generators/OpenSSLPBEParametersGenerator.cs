namespace Org.BouncyCastle.Crypto.Generators;

using Org.BouncyCastle.Sharpen;
using DigestFactory = Org.BouncyCastle.Crypto.Utilities.DigestFactory;
using ICipherParameters = Org.BouncyCastle.Crypto.ICipherParameters;
using IDigest = Org.BouncyCastle.Crypto.IDigest;
using KeyParameter = Org.BouncyCastle.Crypto.Parameters.KeyParameter;
using ParametersWithIV = Org.BouncyCastle.Crypto.Parameters.ParametersWithIV;
using PbeParametersGenerator = Org.BouncyCastle.Crypto.PbeParametersGenerator;

/// <summary>Generator for PBE derived keys and ivs as usd by OpenSSL.</summary>
/// <remarks>
/// <para>
/// Originally this scheme was a simple extension of PKCS 5 V2.0 Scheme 1 using MD5 with an
/// iteration count of 1. The default digest was changed to SHA-256 with OpenSSL 1.1.0. This
/// implementation still defaults to MD5, but the digest can now be set.
/// </para><para></para>
/// </remarks>
public partial class OpenSslPbeParametersGenerator : PbeParametersGenerator {
	private readonly IDigest digest;

	/// <summary>Construct a OpenSSL Parameters generator - digest the original MD5.</summary>
	public OpenSslPbeParametersGenerator() : this(DigestFactory.CreateMD5()) {
	}

	/// <summary>Construct a OpenSSL Parameters generator - digest as specified.</summary>
	/// <param name="digest">the digest to use as the PRF.</param>
	public OpenSslPbeParametersGenerator(IDigest digest) {
		this.digest = digest;
	}

	/// <summary>Initialise - note the iteration count for this algorithm is fixed at 1.</summary>
	/// <param name="password">password to use.</param>
	/// <param name="salt">salt to use.</param>
	public virtual void Init(byte[] password, byte[] salt) {
		base.Init(password, salt, 1);
	}

	/// <summary>the derived key function, the ith hash of the password and the salt.</summary>
	private byte[] GenerateDerivedKey(int bytesNeeded) {
		byte[] buf = new byte[digest.GetDigestSize()];
		byte[] key = new byte[bytesNeeded];
		int offset = 0;
		for (; ; ) {
			digest.BlockUpdate(mPassword, 0, mPassword.Length);
			digest.BlockUpdate(mSalt, 0, mSalt.Length);
			digest.DoFinal(buf, 0);
			int len = (bytesNeeded > buf.Length) ? buf.Length : bytesNeeded;
			JavaSystem.Arraycopy(buf, 0, key, offset, len);
			offset += len;
			// check if we need any more
			bytesNeeded -= len;
			if (bytesNeeded == 0) {
				break;
			}
			// do another round
			digest.Reset();
			digest.BlockUpdate(buf, 0, buf.Length);
		}
		return key;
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
	/// <remarks>
	/// Throws <c>IllegalArgumentException</c> if keySize + ivSize is larger than the base hash size.
	/// </remarks>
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
	/// <remarks>Throws <c>IllegalArgumentException</c> if the key length larger than the base hash size.</remarks>
	public override ICipherParameters GenerateDerivedMacParameters(int keySize) {
		return GenerateDerivedParameters(keySize);
	}
}
