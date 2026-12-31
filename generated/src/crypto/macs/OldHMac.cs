namespace Org.BouncyCastle.Crypto.Macs;

using Org.BouncyCastle.Sharpen;
using ICipherParameters = Org.BouncyCastle.Crypto.ICipherParameters;
using IDigest = Org.BouncyCastle.Crypto.IDigest;
using IMac = Org.BouncyCastle.Crypto.IMac;
using KeyParameter = Org.BouncyCastle.Crypto.Parameters.KeyParameter;

/// <summary>
/// HMAC implementation based on RFC2104
///
/// H(K XOR opad, H(K XOR ipad, text))
/// </summary>
public partial class OldHMac : IMac {
	private const int BLOCK_LENGTH = 64;

	private const byte IPAD = unchecked((byte)(0x36));

	private const byte OPAD = unchecked((byte)(0x5C));

	private IDigest digest;

	private int digestSize;

	private byte[] inputPad = new byte[BLOCK_LENGTH];

	private byte[] outputPad = new byte[BLOCK_LENGTH];

	/// <remarks>Deprecated. uses incorrect pad for SHA-512 and SHA-384 use HMac.</remarks>
	public OldHMac(IDigest digest) {
		this.digest = digest;
		digestSize = digest.GetDigestSize();
	}

	public virtual string AlgorithmName {
		get {
			return digest.AlgorithmName + "/HMAC";
		}
	}

	public virtual IDigest UnderlyingDigest {
		get {
			return digest;
		}
	}

	public virtual void Init(ICipherParameters @params) {
		digest.Reset();
		byte[] key = ((KeyParameter)@params).Key;
		if (key.Length > BLOCK_LENGTH) {
			digest.BlockUpdate(key, 0, key.Length);
			digest.DoFinal(inputPad, 0);
			for (int i = digestSize; i < inputPad.Length; i++) {
				inputPad[i] = 0;
			}
		}
		else {
			JavaSystem.Arraycopy(key, 0, inputPad, 0, key.Length);
			for (int i = key.Length; i < inputPad.Length; i++) {
				inputPad[i] = 0;
			}
		}
		outputPad = new byte[inputPad.Length];
		JavaSystem.Arraycopy(inputPad, 0, outputPad, 0, inputPad.Length);
		for (int i = 0; i < inputPad.Length; i++) {
			inputPad[i] ^= IPAD;
		}
		for (int i = 0; i < outputPad.Length; i++) {
			outputPad[i] ^= OPAD;
		}
		digest.BlockUpdate(inputPad, 0, inputPad.Length);
	}

	public virtual int GetMacSize() {
		return digestSize;
	}

	public virtual void Update(byte @in) {
		digest.Update(@in);
	}

	public virtual void BlockUpdate(byte[] @in, int inOff, int len) {
		digest.BlockUpdate(@in, inOff, len);
	}

	public virtual int DoFinal(byte[] @out, int outOff) {
		byte[] tmp = new byte[digestSize];
		digest.DoFinal(tmp, 0);
		digest.BlockUpdate(outputPad, 0, outputPad.Length);
		digest.BlockUpdate(tmp, 0, tmp.Length);
		int len = digest.DoFinal(@out, outOff);
		Reset();
		return len;
	}

	/// <summary>Reset the mac generator.</summary>
	public virtual void Reset() {
		/*
		 * reset the underlying digest.
		 */
		digest.Reset();
		/*
		 * reinitialize the digest.
		 */
		digest.BlockUpdate(inputPad, 0, inputPad.Length);
	}
}
