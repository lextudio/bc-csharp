namespace Org.BouncyCastle.Pqc.Crypto.Newhope;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using AsymmetricCipherKeyPair = Org.BouncyCastle.Crypto.AsymmetricCipherKeyPair;
using ExchangePair = Org.BouncyCastle.Pqc.Crypto.ExchangePair;
using IXof = Org.BouncyCastle.Crypto.IXof;
using KeyGenerationParameters = Org.BouncyCastle.Crypto.KeyGenerationParameters;
using SecureRandom = Org.BouncyCastle.Security.SecureRandom;
using ShakeDigest = Org.BouncyCastle.Crypto.Digests.ShakeDigest;

/// <summary>
/// A processor with associated builders for doing secret key transformation using
/// the New Hope algorithm.
/// </summary>
public partial class NHSecretKeyProcessor {
	/// <summary>Party U (initiator) processor builder.</summary>
	public partial class PartyUBuilder {
		internal readonly AsymmetricCipherKeyPair aKp;

		internal readonly NHAgreement agreement = new NHAgreement();

		internal byte[] sharedInfo = null;

		internal bool used = false;

		public PartyUBuilder(SecureRandom random) {
			NHKeyPairGenerator kpGen = new NHKeyPairGenerator();
			kpGen.Init(new KeyGenerationParameters(random, 2048));
			aKp = kpGen.GenerateKeyPair();
			agreement.Init(aKp.Private);
		}

		public virtual NHSecretKeyProcessor.PartyUBuilder WithSharedInfo(byte[] sharedInfo) {
			this.sharedInfo = Arrays.Clone(sharedInfo);
			return this;
		}

		public virtual byte[] PartA {
			get {
				return ((NHPublicKeyParameters)aKp.Public).PubData;
			}
		}

		public virtual NHSecretKeyProcessor Build(byte[] partB) {
			if (used) {
				throw new System.InvalidOperationException("builder already used");
			}
			used = true;
			return new NHSecretKeyProcessor(agreement.CalculateAgreement(new NHPublicKeyParameters(partB)), sharedInfo);
		}
	}

	/// <summary>Party V (responder) processor builder.</summary>
	public partial class PartyVBuilder {
		protected readonly SecureRandom random;

		internal byte[] sharedInfo = null;

		internal byte[] sharedSecret = null;

		internal bool used = false;

		public PartyVBuilder(SecureRandom random) {
			this.random = random;
		}

		public virtual NHSecretKeyProcessor.PartyVBuilder WithSharedInfo(byte[] sharedInfo) {
			this.sharedInfo = Arrays.Clone(sharedInfo);
			return this;
		}

		public virtual byte[] GetPartB(byte[] partUContribution) {
			NHExchangePairGenerator exchGen = new NHExchangePairGenerator(random);
			ExchangePair bEp = exchGen.GenerateExchange(new NHPublicKeyParameters(partUContribution));
			sharedSecret = bEp.SharedValue;
			return ((NHPublicKeyParameters)bEp.PublicKey).PubData;
		}

		public virtual NHSecretKeyProcessor Build() {
			if (used) {
				throw new System.InvalidOperationException("builder already used");
			}
			used = true;
			return new NHSecretKeyProcessor(sharedSecret, sharedInfo);
		}
	}

	private readonly IXof xof = new ShakeDigest(256);

	private NHSecretKeyProcessor(byte[] secret, byte[] shared) {
		xof.BlockUpdate(secret, 0, secret.Length);
		if (shared != null) {
			xof.BlockUpdate(shared, 0, shared.Length);
		}
		Arrays.Fill(secret, unchecked((byte)(0)));
	}

	public virtual byte[] ProcessKey(byte[] initialKey) {
		byte[] xorBytes = new byte[initialKey.Length];
		xof.OutputFinal(xorBytes, 0, xorBytes.Length);
		Xor(initialKey, xorBytes);
		Arrays.Fill(xorBytes, unchecked((byte)(0)));
		return initialKey;
	}

	private static void Xor(byte[] a, byte[] b) {
		for (int i = 0; i != a.Length; i++) {
			a[i] ^= b[i];
		}
	}
}
