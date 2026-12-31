namespace Org.BouncyCastle.Crypto.Parameters;

using Org.BouncyCastle.Sharpen;
using FrodoKemEngine = Org.BouncyCastle.Crypto.Kems.Frodo.FrodoKemEngine;
using IKemParameters = Org.BouncyCastle.Crypto.IKemParameters;

/// <summary>Parameter sets for FrodoKEM as standardised in ISO/IEC 18033-2:2006/Amd 2:2026, Clause 14.</summary>
/// <remarks>
/// <para>
/// For each of the two standardised security levels (976 and 1344) there are, in both a SHAKE128 and
/// an AES-128 matrix-generation variant:
/// </para><list type="bullet">
///   <item><description>the salted "FrodoKEM" variant (<see cref="FrodoKemParameters.frodokem976shake"/>, <see cref="FrodoKemParameters.frodokem1344shake"/>,
///       <see cref="FrodoKemParameters.frodokem976aes"/>, <see cref="FrodoKemParameters.frodokem1344aes"/>), which applies the Salted Fujisaki-Okamoto
///       transform for tight multi-ciphertext security; and</description></item>
///   <item><description>the ephemeral "eFrodoKEM" variant (<see cref="FrodoKemParameters.efrodokem976shake"/>, <see cref="FrodoKemParameters.efrodokem1344shake"/>,
///       <see cref="FrodoKemParameters.efrodokem976aes"/>, <see cref="FrodoKemParameters.efrodokem1344aes"/>), which omits the salt and must only be
///       used where fewer than 2^8 ciphertexts are produced per public key.</description></item>
/// </list>
/// </remarks>
public partial class FrodoKemParameters : IKemParameters {
	// salted FrodoKEM (the standard variant) - SHAKE128 matrix generation
	public static readonly FrodoKemParameters frodokem976shake = new FrodoKemParameters("frodokem976shake", 976, 16, 3, true, false);

	public static readonly FrodoKemParameters frodokem1344shake = new FrodoKemParameters("frodokem1344shake", 1344, 16, 4, true, false);

	// ephemeral eFrodoKEM (unsalted) - SHAKE128 matrix generation
	public static readonly FrodoKemParameters efrodokem976shake = new FrodoKemParameters("efrodokem976shake", 976, 16, 3, false, false);

	public static readonly FrodoKemParameters efrodokem1344shake = new FrodoKemParameters("efrodokem1344shake", 1344, 16, 4, false, false);

	// salted FrodoKEM - AES-128 matrix generation
	public static readonly FrodoKemParameters frodokem976aes = new FrodoKemParameters("frodokem976aes", 976, 16, 3, true, true);

	public static readonly FrodoKemParameters frodokem1344aes = new FrodoKemParameters("frodokem1344aes", 1344, 16, 4, true, true);

	// ephemeral eFrodoKEM (unsalted) - AES-128 matrix generation
	public static readonly FrodoKemParameters efrodokem976aes = new FrodoKemParameters("efrodokem976aes", 976, 16, 3, false, true);

	public static readonly FrodoKemParameters efrodokem1344aes = new FrodoKemParameters("efrodokem1344aes", 1344, 16, 4, false, true);

	private readonly string name;

	private readonly int n;

	private readonly int D;

	private readonly int B;

	private readonly bool salted;

	private readonly bool aes;

	private readonly int defaultKeySize;

	private FrodoKemParameters(string name, int n, int D, int B, bool salted, bool aes) {
		this.name = name;
		this.n = n;
		this.D = D;
		this.B = B;
		this.salted = salted;
		this.aes = aes;
		this.defaultKeySize = B * FrodoKemEngine.nbar * FrodoKemEngine.nbar;
	}

	public virtual string Name {
		get {
			return name;
		}
	}

	public virtual int SessionKeySize {
		get {
			return defaultKeySize;
		}
	}

	public virtual int EncapsulationLength {
		get {
			return FrodoKemEngine.GetInstance(this).CipherTextSize;
		}
	}

	public virtual int N {
		get {
			return n;
		}
	}

	public virtual int GetD() {
		return D;
	}

	public virtual int GetB() {
		return B;
	}

	public virtual bool IsSalted {
		get {
			return salted;
		}
	}

	public virtual bool IsAes {
		get {
			return aes;
		}
	}
}
