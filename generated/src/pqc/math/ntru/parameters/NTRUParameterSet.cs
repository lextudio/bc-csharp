namespace Org.BouncyCastle.Pqc.Math.Ntru.Parameters;

using Org.BouncyCastle.Sharpen;
using Polynomial = Org.BouncyCastle.Pqc.Math.Ntru.Polynomial;

/*
 * Abstract class for all NTRU parameter sets.
 *
 * @see NTRUHPSParameterSet
 * @see NTRUHRSSParameterSet
 * @see <a href="https://ntru.org/f/ntru-20190330.pdf">NTRU specification document</a>
 */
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

	/*
	 * Creates a polynomial based on this parameter set.
	 *
	 * @return an instance of {@link Polynomial}
	 */
	public abstract Polynomial CreatePolynomial();

	/*
	 * n
	 *
	 * @return n is a prime and both 2 and 3 are of order n − 1 in (Z/n)×
	 */
	public virtual int N() {
		return n;
	}

	/*
	 * logq
	 *
	 * @return log2(q)
	 */
	public virtual int LogQ() {
		return logQ;
	}

	/*
	 * q
	 *
	 * @return q is a power of two
	 */
	public virtual int Q() {
		return 1 << logQ;
	}

	/*
	 * The number of random bytes consumed by keygen.
	 *
	 * @return {@code key_seed_bits/8}
	 */
	public virtual int SeedBytes() {
		return seedBytes;
	}

	/*
	 * The number of bytes used to key the implicit rejection mechanism.
	 *
	 * @return {@code prf_key_bits/8}
	 */
	public virtual int PrfKeyBytes() {
		return prfKeyBytes;
	}

	/*
	 * @return {@code kem_shared_key_bits/8}
	 */
	public virtual int SharedKeyBytes() {
		return sharedKeyBytes;
	}

	/*
	 * @return {@code sample_iid_bits/8}
	 */
	public virtual int SampleIidBytes() {
		return n - 1;
	}

	/*
	 * @return {@code sample_xed_type_bits}
	 */
	public virtual int SampleFixedTypeBytes() {
		return (30 * (n - 1) + 7) / 8;
	}

	/*
	 * @return {@code sample_key_bits/8}
	 */
	public abstract int SampleFgBytes();

	/*
	 * @return {@code sample_plaintext_bits/8}
	 */
	public abstract int SampleRmBytes();

	public virtual int PackDegree() {
		return n - 1;
	}

	/*
	 * @return {@code packed_s3_bytes}
	 */
	public virtual int PackTrinaryBytes() {
		return (PackDegree() + 4) / 5;
	}

	/*
	 * The number of bytes in a plaintext for the DPKE.
	 *
	 * @return {@code dpke_plaintext_bytes}
	 */
	public virtual int OwcpaMsgBytes() {
		return 2 * PackTrinaryBytes();
	}

	/*
	 * The number of bytes in a public key for the DPKE.
	 *
	 * @return {@code dpke_public_key_bytes}
	 */
	public virtual int OwcpaPublicKeyBytes() {
		return (logQ * PackDegree() + 7) / 8;
	}

	/*
	 * The number of bytes in a private key for the DPKE.
	 *
	 * @return {@code dpke_private_key_bytes}
	 */
	public virtual int OwcpaSecretKeyBytes() {
		return 2 * PackTrinaryBytes() + OwcpaPublicKeyBytes();
	}

	/*
	 * The number of bytes in a ciphertext for the DPKE.
	 *
	 * @return {@code dpke_ciphertext_bytes}
	 */
	public virtual int OwcpaBytes() {
		return (logQ * PackDegree() + 7) / 8;
	}

	/*
	 * The number of bytes in a public key for the KEM.
	 *
	 * @return {@code kem_public_key_bytes}
	 */
	public virtual int NtruPublicKeyBytes() {
		return OwcpaPublicKeyBytes();
	}

	/*
	 * The number of bytes in a private key for the KEM.
	 *
	 * @return {@code kem_private_key_bytes}
	 */
	public virtual int NtruSecretKeyBytes() {
		return OwcpaSecretKeyBytes() + prfKeyBytes;
	}

	/*
	 * The number of bytes in a ciphertext for the KEM.
	 *
	 * @return {@code kem_ciphertext_bytes}
	 */
	public virtual int NtruCiphertextBytes() {
		return OwcpaBytes();
	}
}
