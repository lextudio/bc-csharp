namespace Org.BouncyCastle.Pqc.Crypto.Ntru;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using IEncapsulatedSecretExtractor = Org.BouncyCastle.Crypto.IEncapsulatedSecretExtractor;
using NtruParameterSet = Org.BouncyCastle.Pqc.Math.Ntru.Parameters.NtruParameterSet;
using Sha3Digest = Org.BouncyCastle.Crypto.Digests.Sha3Digest;

/// <summary>NTRU secret encapsulation extractor.</summary>
public partial class NtruKemExtractor : IEncapsulatedSecretExtractor {
	private readonly NtruPrivateKeyParameters ntruPrivateKey;

	/// <summary>
	/// Constructor.
	/// an NTRU parameter
	/// </summary>
	/// <param name="ntruPrivateKey">private key used to encapsulate the secret</param>
	public NtruKemExtractor(NtruPrivateKeyParameters ntruPrivateKey) {
		if (ntruPrivateKey == null) {
			throw new System.ArgumentNullException(null, "'ntruPrivateKey' cannot be null");
		}
		this.ntruPrivateKey = ntruPrivateKey;
	}

	public virtual byte[] ExtractSecret(byte[] encapsulation) {
		NtruParameterSet parameterSet = ntruPrivateKey.Parameters.GetParameterSet();
		if (encapsulation == null) {
			throw new System.ArgumentNullException(null, "'encapsulation' cannot be null");
		}
		if (encapsulation.Length != parameterSet.NtruCiphertextBytes()) {
			throw new System.ArgumentException("encapsulation");
		}
		byte[] sk = this.ntruPrivateKey.privateKey;
		Ntruowcpa owcpa = new Ntruowcpa(parameterSet);
		OwcpaDecryptResult owcpaResult = owcpa.Decrypt(encapsulation, sk);
		byte[] rm = owcpaResult.rm;
		int fail = owcpaResult.fail;
		/* If fail = 0 then c = Enc(h, rm). There is no need to re-encapsulate. */
		/* See comment in owcpa_dec for details.                                */
		Sha3Digest sha3256 = new Sha3Digest(256);
		byte[] k = new byte[sha3256.GetDigestSize()];
		sha3256.BlockUpdate(rm, 0, rm.Length);
		sha3256.DoFinal(k, 0);
		/* shake(secret PRF key || input ciphertext) */
		sha3256.BlockUpdate(sk, parameterSet.OwcpaSecretKeyBytes(), parameterSet.PrfKeyBytes());
		sha3256.BlockUpdate(encapsulation, 0, encapsulation.Length);
		sha3256.DoFinal(rm, 0);
		Cmov(k, rm, (byte)fail);
		byte[] sharedKey = Arrays.CopyOfRange(k, 0, parameterSet.SharedKeyBytes());
		Arrays.Clear(k);
		return sharedKey;
	}

	private void Cmov(byte[] r, byte[] x, byte b) {
		b = (byte)(~(sbyte)b + 1);
		for (int i = 0; i < r.Length; i++) {
			r[i] = unchecked((byte)(r[i] ^ ((sbyte)b & ((sbyte)x[i] ^ (sbyte)r[i]))));
		}
	}

	public virtual int EncapsulationLength {
		get {
			return ntruPrivateKey.Parameters.GetEncapsulationLength();
		}
	}
}
