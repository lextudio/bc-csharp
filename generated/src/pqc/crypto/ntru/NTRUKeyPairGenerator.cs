namespace Org.BouncyCastle.Pqc.Crypto.Ntru;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using AsymmetricCipherKeyPair = Org.BouncyCastle.Crypto.AsymmetricCipherKeyPair;
using IAsymmetricCipherKeyPairGenerator = Org.BouncyCastle.Crypto.IAsymmetricCipherKeyPairGenerator;
using KeyGenerationParameters = Org.BouncyCastle.Crypto.KeyGenerationParameters;
using NtruParameterSet = Org.BouncyCastle.Pqc.Math.Ntru.Parameters.NtruParameterSet;
using SecureRandom = Org.BouncyCastle.Security.SecureRandom;

/// <summary>Key generator for NTRU.</summary>
/// <remarks>
/// Note: the <see cref="NtruKeyPairGenerator.Init"/> method only accepts <see cref="NtruKeyParameters"/>. Otherwise, a
/// <c>ClassCastException</c> may occur.
/// </remarks>
public partial class NtruKeyPairGenerator : IAsymmetricCipherKeyPairGenerator {
	private NtruKeyGenerationParameters @params;

	private SecureRandom random;

	public virtual void Init(KeyGenerationParameters param) {
		this.@params = (NtruKeyGenerationParameters)param;
		this.random = param.Random;
	}

	public virtual AsymmetricCipherKeyPair GenerateKeyPair() {
		NtruParameters parameters = @params.GetParameters();
		NtruParameterSet parameterSet = parameters.GetParameterSet();
		byte[] seed = new byte[parameterSet.SampleFgBytes()];
		random.NextBytes(seed);
		Ntruowcpa owcpa = new Ntruowcpa(parameterSet);
		OwcpaKeyPair owcpaKeys = owcpa.Keypair(seed);
		byte[] publicKey = owcpaKeys.publicKey;
		byte[] prfBytes = new byte[parameterSet.PrfKeyBytes()];
		random.NextBytes(prfBytes);
		byte[] privateKey = Arrays.Concatenate(owcpaKeys.privateKey, prfBytes);
		return new AsymmetricCipherKeyPair(new NtruPublicKeyParameters(parameters, publicKey), new NtruPrivateKeyParameters(parameters, privateKey));
	}
}
