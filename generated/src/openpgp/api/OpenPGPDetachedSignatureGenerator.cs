namespace Org.BouncyCastle.Bcpg.OpenPgp.Api;

using Org.BouncyCastle.Sharpen;
using PgpSignature = Org.BouncyCastle.Bcpg.OpenPgp.PgpSignature;
using PgpSignatureGenerator = Org.BouncyCastle.Bcpg.OpenPgp.PgpSignatureGenerator;

/*
 * High-Level OpenPGP Signature Generator for Detached Signatures.
 * Detached signatures can be stored and distributed as a distinct object alongside the signed data.
 * They are used for example to sign Release files of some Linux software distributions.
 * <p>
 * To use this class, instantiate it, optionally providing a concrete {@link OpenPGPImplementation} and
 * {@link OpenPGPPolicy} for algorithm policing.
 * Then, add the desired {@link OpenPGPKey} you want to use for signing the data via one or more
 * calls to {@link #addSigningKey(OpenPGPKey, KeyPassphraseProvider)}.
 * You have fine-grained control over the signature by using the method
 * {@link #addSigningKey(OpenPGPKey.OpenPGPSecretKey, char[], SignatureParameters.Callback)}.
 * Lastly, retrieve a list of detached {@link OpenPGPSignature.OpenPGPDocumentSignature signatures} by calling
 * {@link #sign(InputStream)}, passing in an {@link InputStream} containing the data you want to sign.
 */
public partial class OpenPgpDetachedSignatureGenerator : AbstractOpenPgpDocumentSignatureGenerator<OpenPgpDetachedSignatureGenerator> {
	/*
	 * Instantiate a signature generator using the default {@link OpenPGPImplementation} and its {@link OpenPGPPolicy}.
	 */
	public OpenPgpDetachedSignatureGenerator() : this(OpenPgpImplementation.GetInstance()) {
	}

	/*
	 * Instantiate a signature generator using the passed in {@link OpenPGPImplementation} and its {@link OpenPGPPolicy}.
	 *
	 * @param implementation custom OpenPGP implementation
	 */
	public OpenPgpDetachedSignatureGenerator(OpenPgpImplementation implementation) : this(implementation, implementation.Policy()) {
	}

	/*
	 * Instantiate a signature generator using a custom {@link OpenPGPImplementation} and custom {@link OpenPGPPolicy}.
	 *
	 * @param implementation custom OpenPGP implementation
	 * @param policy custom OpenPGP policy
	 */
	public OpenPgpDetachedSignatureGenerator(OpenPgpImplementation implementation, IOpenPgpPolicy policy) : base(implementation, policy) {
	}

	/*
	 * Pass in an {@link InputStream} containing the data that shall be signed and return a list of detached
	 * signatures.
	 *
	 * @param inputStream data to be signed
	 * @return detached signatures
	 *
	 * @throws IOException if something goes wrong processing the data
	 * @throws PGPException if signing fails
	 */
	public virtual List<OpenPgpSignature.OpenPgpDocumentSignature> Sign(InputStream inputStream) {
		AddSignToGenerator();
		byte[] buf = new byte[2048];
		int r;
		while ((r = inputStream.ReadInto(buf)) != -1) {
			for (Iterator<object> it = signatureGenerators.Iterator(); it.HasNext(); ) {
				((PgpSignatureGenerator)it.Next()).Update(buf, 0, r);
			}
		}
		List<OpenPgpSignature.OpenPgpDocumentSignature> documentSignatures = new ArrayList<OpenPgpSignature.OpenPgpDocumentSignature>();
		for (int i = 0; i < signatureGenerators.Size(); i++) {
			PgpSignatureGenerator sigGen = signatureGenerators.Get(i);
			PgpSignature signature = sigGen.Generate();
			OpenPgpSignature.OpenPgpDocumentSignature docSig = new OpenPgpSignature.OpenPgpDocumentSignature(signature, signingKeys.Get(i));
			documentSignatures.Add(docSig);
		}
		return documentSignatures;
	}
}
