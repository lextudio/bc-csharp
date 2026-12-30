namespace Org.BouncyCastle.Crypto.Generators;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using DataLengthException = Org.BouncyCastle.Crypto.DataLengthException;
using IDerivationFunction = Org.BouncyCastle.Crypto.IDerivationFunction;
using IDerivationParameters = Org.BouncyCastle.Crypto.IDerivationParameters;
using IDigest = Org.BouncyCastle.Crypto.IDigest;
using IMac = Org.BouncyCastle.Crypto.IMac;
using KMac = Org.BouncyCastle.Crypto.Macs.KMac;
using KdfParameters = Org.BouncyCastle.Crypto.Parameters.KdfParameters;
using KeyParameter = Org.BouncyCastle.Crypto.Parameters.KeyParameter;
using Pack = Org.BouncyCastle.Crypto.Utilities.Pack;

/*
 * The one-step key derivation function of NIST SP 800-56C Rev. 2, Section 4.1, with any of its three
 * auxiliary functions: a hash (Option 1), HMAC keyed with the salt (Option 2), or KMAC keyed with the
 * salt and customised with "KDF" (Option 3).
 * <p>
 * For the hash and HMAC options the output is the concatenation of H(counter || Z || FixedInfo) for a
 * 32-bit big-endian counter starting at 1, truncated to the requested length; with the hash option this is
 * the Concatenation KDF of SP 800-56A ({@link org.bouncycastle.crypto.agreement.kdf.ConcatenationKDFGenerator}).
 * With the KMAC option the standard sets the KMAC output length to the requested length so that a single
 * call, with the counter at 1, produces the whole output. When no salt is given the default salt of the
 * standard is used: for HMAC an all-zero string the size of the hash block (which HMAC's key padding makes
 * equivalent to an empty key), for KMAC128 164 zero bytes and for KMAC256 132 zero bytes.
 * <p>
 * Initialise with a {@link KDFParameters} carrying the shared secret Z and the FixedInfo.
 */
public partial class OneStepKdfBytesGenerator : IDerivationFunction {
	private const int KMAC128_DEFAULT_SALT_LENGTH = 164;

	private const int KMAC256_DEFAULT_SALT_LENGTH = 132;

	private readonly IDigest digest;

	private readonly IMac mac;

	private readonly byte[] salt;

	private readonly int hLen;

	private byte[] z;

	private byte[] fixedInfo;

	/*
	 * Option 1: a hash function as the auxiliary function.
	 *
	 * @param digest the hash function.
	 */
	public OneStepKdfBytesGenerator(IDigest digest) {
		this.digest = digest;
		this.mac = null;
		this.salt = null;
		this.hLen = digest.GetDigestSize();
	}

	/*
	 * Option 2 or 3: HMAC or KMAC as the auxiliary function, keyed with the salt. A KMAC must have been
	 * constructed with the customization string "KDF" as the standard requires.
	 *
	 * @param mac  the HMAC or KMAC to use.
	 * @param salt the salt, or null for the standard's default salt.
	 */
	public OneStepKdfBytesGenerator(IMac mac, byte[] salt) {
		this.digest = null;
		this.mac = mac;
		this.hLen = mac.GetMacSize();
		if (salt == null || salt.Length == 0) {
			if (mac is KMac) {
				this.salt = new byte[mac.GetMacSize() == 32 ? KMAC128_DEFAULT_SALT_LENGTH : KMAC256_DEFAULT_SALT_LENGTH];
			}
			else {
				this.salt = new byte[0];
			}
		}
		else {
			this.salt = Arrays.Clone(salt);
		}
	}

	public virtual void Init(IDerivationParameters param) {
		if (!(param is KdfParameters)) {
			throw new System.ArgumentException("KDF parameters required for OneStepKDFBytesGenerator");
		}
		KdfParameters p = (KdfParameters)param;
		this.z = p.GetSharedSecret();
		this.fixedInfo = p.GetIV();
		if (this.z == null) {
			throw new System.ArgumentException("shared secret Z required");
		}
		if (this.fixedInfo == null) {
			this.fixedInfo = new byte[0];
		}
	}

	public virtual IDigest GetDigest() {
		return digest;
	}

	public virtual int GenerateBytes(byte[] @out, int outOff, int len) {
		if ((@out.Length - len) < outOff) {
			throw new DataLengthException("output buffer too small");
		}
		if (len <= 0) {
			throw new System.ArgumentException("len must be positive");
		}
		if (z == null) {
			throw new System.InvalidOperationException("generator not initialised");
		}
		byte[] counter = Pack.IntToBigEndian(1);
		if (mac is KMac) {
			// Option 3: H_outputBits is L, so one invocation with the counter at 1 delivers the whole output
			mac.Init(new KeyParameter(salt));
			mac.BlockUpdate(counter, 0, counter.Length);
			mac.BlockUpdate(z, 0, z.Length);
			mac.BlockUpdate(fixedInfo, 0, fixedInfo.Length);
			((KMac)mac).OutputFinal(@out, outOff, len);
			return len;
		}
		long reps = ((long)len + hLen - 1) / hLen;
		if (reps > 0xFFFFFFFFL) {
			throw new System.ArgumentException("output length too large");
		}
		byte[] block = new byte[hLen];
		int outPos = outOff;
		int remaining = len;
		for (int i = 1; remaining > 0; i++) {
			Pack.IntToBigEndian(i, counter, 0);
			if (digest != null) {
				digest.BlockUpdate(counter, 0, counter.Length);
				digest.BlockUpdate(z, 0, z.Length);
				digest.BlockUpdate(fixedInfo, 0, fixedInfo.Length);
				digest.DoFinal(block, 0);
			}
			else {
				mac.Init(new KeyParameter(salt));
				mac.BlockUpdate(counter, 0, counter.Length);
				mac.BlockUpdate(z, 0, z.Length);
				mac.BlockUpdate(fixedInfo, 0, fixedInfo.Length);
				mac.DoFinal(block, 0);
			}
			int toCopy = JavaMath.Min(hLen, remaining);
			JavaSystem.Arraycopy(block, 0, @out, outPos, toCopy);
			outPos += toCopy;
			remaining -= toCopy;
		}
		Arrays.Clear(block);
		return len;
	}
}
