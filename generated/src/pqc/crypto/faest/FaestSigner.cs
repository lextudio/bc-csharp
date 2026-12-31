namespace Org.BouncyCastle.Pqc.Crypto.Faest;

using Org.BouncyCastle.Sharpen;
using CryptoServicesRegistrar = Org.BouncyCastle.Crypto.CryptoServicesRegistrar;
using ICipherParameters = Org.BouncyCastle.Crypto.ICipherParameters;
using IMessageSigner = Org.BouncyCastle.Pqc.Crypto.IMessageSigner;
using ParametersWithRandom = Org.BouncyCastle.Crypto.Parameters.ParametersWithRandom;
using SecureRandom = Org.BouncyCastle.Security.SecureRandom;

/// <summary>FAEST signature generation and verification engine.</summary>
/// <remarks>
/// <para>
/// Exposes the standard <see cref="IMessageSigner"/> interface by delegating to the
/// core <c>Faest.sign</c> and <c>Faest.verify</c> routines. For signing,
/// a fresh salt (<c>rho</c>) is drawn from the supplied (or default) random
/// source on each invocation; the OWF output needed by the signing algorithm
/// is re‑derived internally from the private key.
/// </para>
///
/// <para>References:</para>
/// <list type="bullet">
///   <item><description><see href="https://faest.info/">FAEST Official Website</see></description></item>
///   <item><description><see href="https://csrc.nist.gov/csrc/media/Projects/pqc-dig-sig/documents/round-2/spec-files/faest-spec-round2-web.pdf">FAEST v2.0 Specification Document (NIST Round 2)</see></description></item>
///   <item><description><see href="https://github.com/faest-sign/faest-ref">FAEST Reference Implementation (C)</see></description></item>
/// </list>
/// </remarks>
public partial class FaestSigner : IMessageSigner {
	private FaestParameters @params;

	private FaestPublicKeyParameters pubKey;

	private FaestPrivateKeyParameters privKey;

	private SecureRandom random;

	public virtual void Init(bool forSigning, ICipherParameters param) {
		if (forSigning) {
			pubKey = null;
			if (param is ParametersWithRandom) {
				ParametersWithRandom withRandom = (ParametersWithRandom)param;
				privKey = (FaestPrivateKeyParameters)withRandom.Parameters;
				random = withRandom.Random;
			}
			else {
				privKey = (FaestPrivateKeyParameters)param;
				random = CryptoServicesRegistrar.SecureRandom;
			}
			@params = privKey.GetParameters();
		}
		else {
			pubKey = (FaestPublicKeyParameters)param;
			@params = pubKey.GetParameters();
			privKey = null;
			random = null;
		}
	}

	public virtual byte[] GenerateSignature(byte[] message) {
		if (privKey == null) {
			throw new System.InvalidOperationException("FaestSigner not initialized for signing");
		}
		byte[] rho = new byte[@params.LambdaBytes];
		random.NextBytes(rho);
		byte[] sig = new byte[@params.SigSize];
		Faest.Sign(sig, message, privKey.GetOwfKey(), privKey.GetOwfInput(), PubKeyOwfOutputFromPrivate(privKey), rho, @params);
		return sig;
	}

	public virtual bool VerifySignature(byte[] message, byte[] signature) {
		if (pubKey == null) {
			throw new System.InvalidOperationException("FaestSigner not initialized for verification");
		}
		if (signature.Length != @params.SigSize) {
			return false;
		}
		return Faest.Verify(message, signature, pubKey.GetOwfInput(), pubKey.GetOwfOutput(), @params) == 0;
	}

	/// <summary>
	/// Re-derive the OWF output from a private key (used during sign because the
	///  upstream sign API needs both the secret OWF key and the public OWF output).
	/// </summary>
	private static byte[] PubKeyOwfOutputFromPrivate(FaestPrivateKeyParameters priv) {
		FaestParameters p = priv.GetParameters();
		byte[] @out = new byte[p.OwfOutputSize];
		Faest.Owf(priv.GetOwfKey(), priv.GetOwfInput(), @out, p);
		return @out;
	}
}
