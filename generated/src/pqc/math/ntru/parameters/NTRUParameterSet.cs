namespace Org.BouncyCastle.Pqc.Math.Ntru.Parameters;

using Org.BouncyCastle.Sharpen;
using Polynomial = Org.BouncyCastle.Pqc.Math.Ntru.Polynomial;

/// <summary>Abstract class for all NTRU parameter sets.</summary>
/// <seealso cref="NtruhpsParameterSet"/>
/// <seealso cref="NtruhrssParameterSet"/>
/// <seealso href="https://ntru.org/f/ntru-20190330.pdf"/>
public abstract partial class NtruParameterSet {
	private readonly int n;

	private readonly int logQ;

	private readonly int seedBytes;

	private readonly int prfKeyBytes;

	private readonly int sharedKeyBytes;

	public NtruParameterSet(int n, int logQ, int seedBytes, int prfKeyBytes, int sharedKeyBytes) {
		this.n = n;
		this.logQ = logQ;
		this.seedBytes = seedBytes;
		this.prfKeyBytes = prfKeyBytes;
		this.sharedKeyBytes = sharedKeyBytes;
	}

	/// <summary>Creates a polynomial based on this parameter set.</summary>
	/// <returns>an instance of <see cref="Polynomial"/></returns>
	public abstract Polynomial CreatePolynomial();

	/// <summary>n</summary>
	/// <returns>n is a prime and both 2 and 3 are of order n − 1 in (Z/n)×</returns>
	public virtual int N() {
		return n;
	}

	/// <summary>logq</summary>
	/// <returns>log2(q)</returns>
	public virtual int LogQ() {
		return logQ;
	}

	/// <summary>q</summary>
	/// <returns>q is a power of two</returns>
	public virtual int Q() {
		return 1 << logQ;
	}

	/// <summary>The number of random bytes consumed by keygen.</summary>
	/// <returns><c>key_seed_bits/8</c></returns>
	public virtual int SeedBytes() {
		return seedBytes;
	}

	/// <summary>The number of bytes used to key the implicit rejection mechanism.</summary>
	/// <returns><c>prf_key_bits/8</c></returns>
	public virtual int PrfKeyBytes() {
		return prfKeyBytes;
	}

	/// <returns><c>kem_shared_key_bits/8</c></returns>
	public virtual int SharedKeyBytes() {
		return sharedKeyBytes;
	}

	/// <returns><c>sample_iid_bits/8</c></returns>
	public virtual int SampleIidBytes() {
		return n - 1;
	}

	/// <returns><c>sample_xed_type_bits</c></returns>
	public virtual int SampleFixedTypeBytes() {
		return (30 * (n - 1) + 7) / 8;
	}

	/// <returns><c>sample_key_bits/8</c></returns>
	public abstract int SampleFgBytes();

	/// <returns><c>sample_plaintext_bits/8</c></returns>
	public abstract int SampleRmBytes();

	public virtual int PackDegree() {
		return n - 1;
	}

	/// <returns><c>packed_s3_bytes</c></returns>
	public virtual int PackTrinaryBytes() {
		return (PackDegree() + 4) / 5;
	}

	/// <summary>The number of bytes in a plaintext for the DPKE.</summary>
	/// <returns><c>dpke_plaintext_bytes</c></returns>
	public virtual int OwcpaMsgBytes() {
		return 2 * PackTrinaryBytes();
	}

	/// <summary>The number of bytes in a public key for the DPKE.</summary>
	/// <returns><c>dpke_public_key_bytes</c></returns>
	public virtual int OwcpaPublicKeyBytes() {
		return (logQ * PackDegree() + 7) / 8;
	}

	/// <summary>The number of bytes in a private key for the DPKE.</summary>
	/// <returns><c>dpke_private_key_bytes</c></returns>
	public virtual int OwcpaSecretKeyBytes() {
		return 2 * PackTrinaryBytes() + OwcpaPublicKeyBytes();
	}

	/// <summary>The number of bytes in a ciphertext for the DPKE.</summary>
	/// <returns><c>dpke_ciphertext_bytes</c></returns>
	public virtual int OwcpaBytes() {
		return (logQ * PackDegree() + 7) / 8;
	}

	/// <summary>The number of bytes in a public key for the KEM.</summary>
	/// <returns><c>kem_public_key_bytes</c></returns>
	public virtual int NtruPublicKeyBytes() {
		return OwcpaPublicKeyBytes();
	}

	/// <summary>The number of bytes in a private key for the KEM.</summary>
	/// <returns><c>kem_private_key_bytes</c></returns>
	public virtual int NtruSecretKeyBytes() {
		return OwcpaSecretKeyBytes() + prfKeyBytes;
	}

	/// <summary>The number of bytes in a ciphertext for the KEM.</summary>
	/// <returns><c>kem_ciphertext_bytes</c></returns>
	public virtual int NtruCiphertextBytes() {
		return OwcpaBytes();
	}
}
