namespace Org.BouncyCastle.Crypto.Utilities;

using Org.BouncyCastle.Sharpen;
using AlgorithmIdentifier = Org.BouncyCastle.Asn1.X509.AlgorithmIdentifier;
using AsymmetricCipherKeyPair = Org.BouncyCastle.Crypto.AsymmetricCipherKeyPair;
using AsymmetricKeyParameter = Org.BouncyCastle.Crypto.AsymmetricKeyParameter;
using IEncapsulatedSecretExtractor = Org.BouncyCastle.Crypto.IEncapsulatedSecretExtractor;
using IEncapsulatedSecretGenerator = Org.BouncyCastle.Crypto.IEncapsulatedSecretGenerator;
using IKemParameters = Org.BouncyCastle.Crypto.IKemParameters;
using ISecretWithEncapsulation = Org.BouncyCastle.Crypto.ISecretWithEncapsulation;
using MLKemExtractor = Org.BouncyCastle.Crypto.Kems.MLKemExtractor;
using MLKemGenerator = Org.BouncyCastle.Crypto.Kems.MLKemGenerator;
using MLKemKeyGenerationParameters = Org.BouncyCastle.Crypto.Parameters.MLKemKeyGenerationParameters;
using MLKemKeyPairGenerator = Org.BouncyCastle.Crypto.Generators.MLKemKeyPairGenerator;
using MLKemParameters = Org.BouncyCastle.Crypto.Parameters.MLKemParameters;
using MLKemPrivateKeyParameters = Org.BouncyCastle.Crypto.Parameters.MLKemPrivateKeyParameters;
using SecureRandom = Org.BouncyCastle.Security.SecureRandom;

/*
 * OtherInfo Generator for which can be used for populating the SuppPrivInfo field used to provide shared
 * secret data used with NIST SP 800-56A agreement algorithms.
 */
public partial class OtherInfoGenerator {
	protected readonly DerOtherInfo.Builder otherInfoBuilder;

	protected readonly SecureRandom random;

	protected bool used = false;

	/*
	 * Create a basic builder with just the compulsory fields.
	 *
	 * @param algorithmID the algorithm associated with this invocation of the KDF.
	 * @param partyUInfo  sender party info.
	 * @param partyVInfo  receiver party info.
	 * @param random a source of randomness.
	 */
	public OtherInfoGenerator(AlgorithmIdentifier algorithmID, byte[] partyUInfo, byte[] partyVInfo, SecureRandom random) {
		this.otherInfoBuilder = new DerOtherInfo.Builder(algorithmID, partyUInfo, partyVInfo);
		this.random = random;
	}

	/*
	 * Party U (initiator) generation.
	 */
	public partial class PartyU : OtherInfoGenerator {
		internal AsymmetricCipherKeyPair aKp;

		internal IEncapsulatedSecretExtractor encSE;

		/*
		 * Create a basic builder with just the compulsory fields for the initiator.
		 *
		 * @param kemParams the key type parameters for populating the private info field.
		 * @param algorithmID the algorithm associated with this invocation of the KDF.
		 * @param partyUInfo  sender party info.
		 * @param partyVInfo  receiver party info.
		 * @param random a source of randomness.
		 */
		public PartyU(IKemParameters kemParams, AlgorithmIdentifier algorithmID, byte[] partyUInfo, byte[] partyVInfo, SecureRandom random) : base(algorithmID, partyUInfo, partyVInfo, random) {
			if (kemParams is MLKemParameters) {
				MLKemKeyPairGenerator kPg = new MLKemKeyPairGenerator();
				kPg.Init(new MLKemKeyGenerationParameters(random, (MLKemParameters)kemParams));
				aKp = kPg.GenerateKeyPair();
				encSE = new MLKemExtractor((MLKemPrivateKeyParameters)aKp.Private);
			}
			else {
				throw new System.ArgumentException("unknown KEMParameters");
			}
		}

		/*
		 * Add optional supplementary public info (DER tagged, implicit, 0).
		 *
		 * @param suppPubInfo supplementary public info.
		 * @return the current builder instance.
		 */
		public virtual OtherInfoGenerator WithSuppPubInfo(byte[] suppPubInfo) {
			this.otherInfoBuilder.WithSuppPubInfo(suppPubInfo);
			return this;
		}

		public virtual byte[] GetSuppPrivInfoPartA() {
			return OtherInfoGenerator.GetEncoded(aKp.Public);
		}

		public virtual DerOtherInfo Generate(byte[] suppPrivInfoPartB) {
			this.otherInfoBuilder.WithSuppPrivInfo(encSE.ExtractSecret(suppPrivInfoPartB));
			return otherInfoBuilder.Build();
		}
	}

	/*
	 * Party V (responder) generation.
	 */
	public partial class PartyV : OtherInfoGenerator {
		internal IEncapsulatedSecretGenerator encSG;

		/*
		 * Create a basic builder with just the compulsory fields for the responder.
		 *
		 * @param kemParams the key type parameters for populating the private info field.
		 * @param algorithmID the algorithm associated with this invocation of the KDF.
		 * @param partyUInfo  sender party info.
		 * @param partyVInfo  receiver party info.
		 * @param random a source of randomness.
		 */
		public PartyV(IKemParameters kemParams, AlgorithmIdentifier algorithmID, byte[] partyUInfo, byte[] partyVInfo, SecureRandom random) : base(algorithmID, partyUInfo, partyVInfo, random) {
			if (kemParams is MLKemParameters) {
				encSG = new MLKemGenerator(random);
			}
			else {
				throw new System.ArgumentException("unknown KEMParameters");
			}
		}

		/*
		 * Add optional supplementary public info (DER tagged, implicit, 0).
		 *
		 * @param suppPubInfo supplementary public info.
		 * @return the current builder instance.
		 */
		public virtual OtherInfoGenerator WithSuppPubInfo(byte[] suppPubInfo) {
			this.otherInfoBuilder.WithSuppPubInfo(suppPubInfo);
			return this;
		}

		public virtual byte[] GetSuppPrivInfoPartB(byte[] suppPrivInfoPartA) {
			used = false;
			try {
				ISecretWithEncapsulation bEp = encSG.GenerateEncapsulated(OtherInfoGenerator.GetPublicKey(suppPrivInfoPartA));
				this.otherInfoBuilder.WithSuppPrivInfo(bEp.GetSecret());
				return bEp.GetEncapsulation();
			}
			catch (System.IO.IOException e) {
				throw new System.ArgumentException("cannot decode public key");
			}
		}

		public virtual DerOtherInfo Generate() {
			if (used) {
				throw new System.InvalidOperationException("builder already used");
			}
			used = true;
			return otherInfoBuilder.Build();
		}
	}

	private static byte[] GetEncoded(AsymmetricKeyParameter pubKey) {
		try {
			return SubjectPublicKeyInfoFactory.CreateSubjectPublicKeyInfo(pubKey).GetEncoded();
		}
		catch (System.IO.IOException e) {
			return null;
		}
	}

	private static AsymmetricKeyParameter GetPublicKey(byte[] enc) {
		return PublicKeyReader.CreateKey(enc);
	}
}
