namespace Org.BouncyCastle.Bcpg.OpenPgp.Api;

using Org.BouncyCastle.Sharpen;
using PgpException = Org.BouncyCastle.Bcpg.OpenPgp.PgpException;
using PgpKeyPair = Org.BouncyCastle.Bcpg.OpenPgp.PgpKeyPair;
using PgpPrivateKey = Org.BouncyCastle.Bcpg.OpenPgp.PgpPrivateKey;
using PgpPublicKey = Org.BouncyCastle.Bcpg.OpenPgp.PgpPublicKey;
using PgpSignature = Org.BouncyCastle.Bcpg.OpenPgp.PgpSignature;
using PgpSignatureGenerator = Org.BouncyCastle.Bcpg.OpenPgp.PgpSignatureGenerator;
using PgpSignatureSubpacketGenerator = Org.BouncyCastle.Bcpg.OpenPgp.PgpSignatureSubpacketGenerator;

internal partial class Utils {
	internal static void AddEmbeddedSiganture(PgpSignature backSig, PgpSignatureSubpacketGenerator hashedSubpackets) {
		if (backSig != null) {
			try {
				hashedSubpackets.AddEmbeddedSignature(true, backSig);
			}
			catch (System.IO.IOException e) {
				throw new PgpException("Cannot encode embedded back-signature.", e);
			}
		}
	}

	internal static PgpSignature GetBackSignature(PgpKeyPair signingSubkey, SignatureParameters backSigParameters, PgpPublicKey publicPrimaryKey, OpenPgpImplementation implementation, Date date) {
		PgpSignature backSig = null;
		if (backSigParameters != null) {
			PgpSignatureGenerator backSigGen = GetPgpSignatureGenerator(implementation, signingSubkey.PublicKey, signingSubkey.PrivateKey, backSigParameters, date, null);
			backSig = backSigGen.GenerateCertification(publicPrimaryKey, signingSubkey.PublicKey);
		}
		return backSig;
	}

	internal static PgpPublicKey InjectCertification(PgpPublicKey publicKey, PgpSignatureGenerator revGen, PgpPublicKey publicPrimaryKey) {
		PgpSignature revocation = revGen.GenerateCertification(publicPrimaryKey, publicKey);
		return PgpPublicKey.AddCertification(publicKey, revocation);
	}

	internal static PgpPublicKey InjectCertification(PgpPublicKey publicKey, PgpSignatureGenerator revGen) {
		// Inject signature into the certificate
		PgpSignature revocation = revGen.GenerateCertification(publicKey);
		return PgpPublicKey.AddCertification(publicKey, revocation);
	}

	internal static PgpPublicKey InjectCertification(string userId, PgpPublicKey publicPrimaryKey, PgpSignatureGenerator uidSigGen) {
		// Inject UID and signature into the certificate
		PgpSignature uidSig = uidSigGen.GenerateCertification(userId, publicPrimaryKey);
		return PgpPublicKey.AddCertification(publicPrimaryKey, userId, uidSig);
	}

	internal static PgpPublicKey InjectCertification(byte[] rawUserId, PgpPublicKey publicPrimaryKey, PgpSignatureGenerator uidSigGen) {
		// Inject UID and signature into the certificate, over the user-id's bytes as they are
		PgpSignature uidSig = uidSigGen.GenerateCertification(rawUserId, publicPrimaryKey);
		return PgpPublicKey.AddCertification(publicPrimaryKey, rawUserId, uidSig);
	}

	public partial interface IHashedSubpacketsOperation {
		void Operate(PgpSignatureSubpacketGenerator hashedSubpackets);
	}

	public sealed class IHashedSubpacketsOperationLambda(System.Action<PgpSignatureSubpacketGenerator> body) : IHashedSubpacketsOperation {
		public void Operate(PgpSignatureSubpacketGenerator a0) {
			body(a0);
		}
	}

	internal static PgpSignatureGenerator GetPgpSignatureGenerator(OpenPgpImplementation implementationProvider, PgpPublicKey publicKey, PgpPrivateKey privateKey, SignatureParameters parameters, Date date, Utils.IHashedSubpacketsOperation operation) {
		PgpSignatureGenerator sigGen = new PgpSignatureGenerator(implementationProvider.PgpContentSignerBuilder(((int)publicKey.Algorithm), parameters.GetSignatureHashAlgorithmId()), publicKey);
		sigGen.Init(parameters.GetSignatureType(), privateKey);
		return ApplyDefaultSubpackets(publicKey, parameters, date, operation, sigGen);
	}

	internal static PgpSignatureGenerator ApplyDefaultSubpackets(PgpPublicKey publicKey, SignatureParameters parameters, Date date, Utils.IHashedSubpacketsOperation operation, PgpSignatureGenerator sigGen) {
		PgpSignatureSubpacketGenerator hashedSubpackets = new PgpSignatureSubpacketGenerator();
		hashedSubpackets.SetIssuerFingerprint(true, publicKey);
		if (date != null) {
			hashedSubpackets.SetSignatureCreationTime(date);
		}
		if (operation != null) {
			operation.Operate(hashedSubpackets);
		}
		parameters.ApplyToHashedSubpackets(hashedSubpackets);
		sigGen.SetHashedSubpackets(hashedSubpackets.Generate());
		PgpSignatureSubpacketGenerator unhashedSubpackets = new PgpSignatureSubpacketGenerator();
		unhashedSubpackets = parameters.ApplyToUnhashedSubpackets(unhashedSubpackets);
		sigGen.SetUnhashedSubpackets(unhashedSubpackets.Generate());
		return sigGen;
	}

	internal static SignatureParameters ApplySignatureParameters(SignatureParameters.ICallback signatureCallback, SignatureParameters parameters) {
		if (signatureCallback != null) {
			parameters = signatureCallback.Apply(parameters);
		}
		return parameters;
	}
}
