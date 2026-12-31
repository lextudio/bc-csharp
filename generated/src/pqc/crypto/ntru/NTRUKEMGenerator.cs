namespace Org.BouncyCastle.Pqc.Crypto.Ntru;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using AsymmetricKeyParameter = Org.BouncyCastle.Crypto.AsymmetricKeyParameter;
using CryptoServicesRegistrar = Org.BouncyCastle.Crypto.CryptoServicesRegistrar;
using IEncapsulatedSecretGenerator = Org.BouncyCastle.Crypto.IEncapsulatedSecretGenerator;
using ISecretWithEncapsulation = Org.BouncyCastle.Crypto.ISecretWithEncapsulation;
using NtruParameterSet = Org.BouncyCastle.Pqc.Math.Ntru.Parameters.NtruParameterSet;
using Polynomial = Org.BouncyCastle.Pqc.Math.Ntru.Polynomial;
using SecretWithEncapsulationImpl = Org.BouncyCastle.Pqc.Crypto.Utilities.SecretWithEncapsulationImpl;
using SecureRandom = Org.BouncyCastle.Security.SecureRandom;
using Sha3Digest = Org.BouncyCastle.Crypto.Digests.Sha3Digest;

/// <summary>
/// Encapsulate a secret using NTRU. returns a <see cref="ISecretWithEncapsulation"/> as encapsulation.
/// </summary>
/// <seealso cref="NtruKemExtractor"/>
/// <seealso href="https://ntru.org/"/>
public partial class NtruKemGenerator : IEncapsulatedSecretGenerator {
	private readonly SecureRandom random;

	public NtruKemGenerator(SecureRandom random) {
		this.random = CryptoServicesRegistrar.GetSecureRandom(random);
	}

	public virtual ISecretWithEncapsulation GenerateEncapsulated(AsymmetricKeyParameter recipientKey) {
		if (recipientKey == null) {
			throw new System.ArgumentNullException(null, "'recipientKey' cannot be null");
		}
		NtruPublicKeyParameters publicKey = (NtruPublicKeyParameters)recipientKey;
		NtruParameterSet parameterSet = publicKey.Parameters.GetParameterSet();
		NtruSampling sampling = new NtruSampling(parameterSet);
		Ntruowcpa owcpa = new Ntruowcpa(parameterSet);
		byte[] rm = new byte[parameterSet.OwcpaMsgBytes()];
		byte[] rmSeed = new byte[parameterSet.SampleRmBytes()];
		random.NextBytes(rmSeed);
		PolynomialPair pair = sampling.SampleRm(rmSeed);
		Polynomial r = pair.R();
		Polynomial m = pair.M();
		r.S3ToBytes(rm, 0);
		m.S3ToBytes(rm, parameterSet.PackTrinaryBytes());
		Sha3Digest sha3256 = new Sha3Digest(256);
		byte[] k = new byte[sha3256.GetDigestSize()];
		sha3256.BlockUpdate(rm, 0, rm.Length);
		sha3256.DoFinal(k, 0);
		r.Z3ToZq();
		byte[] c = owcpa.Encrypt(r, m, publicKey.publicKey);
		byte[] sharedKey = Arrays.CopyOfRange(k, 0, parameterSet.SharedKeyBytes());
		Arrays.Clear(k);
		return new SecretWithEncapsulationImpl(sharedKey, c);
	}
}
