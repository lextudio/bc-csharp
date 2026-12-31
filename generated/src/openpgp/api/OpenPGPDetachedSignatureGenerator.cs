namespace Org.BouncyCastle.Bcpg.OpenPgp.Api;

using Org.BouncyCastle.Sharpen;
using PgpException = Org.BouncyCastle.Bcpg.OpenPgp.PgpException;
using PgpSignature = Org.BouncyCastle.Bcpg.OpenPgp.PgpSignature;
using PgpSignatureGenerator = Org.BouncyCastle.Bcpg.OpenPgp.PgpSignatureGenerator;

/// <summary>
/// High-Level OpenPGP Signature Generator for Detached Signatures.
/// Detached signatures can be stored and distributed as a distinct object alongside the signed data.
/// They are used for example to sign Release files of some Linux software distributions.
/// </summary>
/// <remarks>
/// To use this class, instantiate it, optionally providing a concrete <see cref="OpenPgpImplementation"/> and
/// <see cref="IOpenPgpPolicy"/> for algorithm policing.
/// Then, add the desired <see cref="OpenPgpKey"/> you want to use for signing the data via one or more
/// calls to <see cref="AbstractOpenPgpDocumentSignatureGenerator{T}.AddSigningKey"/>.
/// You have fine-grained control over the signature by using the method
/// <see cref="AbstractOpenPgpDocumentSignatureGenerator{T}.AddSigningKey"/>.
/// Lastly, retrieve a list of detached <see cref="OpenPgpSignature.OpenPgpDocumentSignature">signatures</see> by calling
/// <see cref="OpenPgpDetachedSignatureGenerator.Sign"/>, passing in an <c>InputStream</c> containing the data you want to sign.
/// </remarks>
public partial class OpenPgpDetachedSignatureGenerator : AbstractOpenPgpDocumentSignatureGenerator<OpenPgpDetachedSignatureGenerator> {
	/// <summary>
	/// Instantiate a signature generator using the default <see cref="OpenPgpImplementation"/> and its <see cref="IOpenPgpPolicy"/>.
	/// </summary>
	public OpenPgpDetachedSignatureGenerator() : this(OpenPgpImplementation.Instance) {
	}

	/// <summary>
	/// Instantiate a signature generator using the passed in <see cref="OpenPgpImplementation"/> and its <see cref="IOpenPgpPolicy"/>.
	/// </summary>
	/// <param name="implementation">custom OpenPGP implementation</param>
	public OpenPgpDetachedSignatureGenerator(OpenPgpImplementation implementation) : this(implementation, implementation.Policy()) {
	}

	/// <summary>
	/// Instantiate a signature generator using a custom <see cref="OpenPgpImplementation"/> and custom <see cref="IOpenPgpPolicy"/>.
	/// </summary>
	/// <param name="implementation">custom OpenPGP implementation</param>
	/// <param name="policy">custom OpenPGP policy</param>
	public OpenPgpDetachedSignatureGenerator(OpenPgpImplementation implementation, IOpenPgpPolicy policy) : base(implementation, policy) {
	}

	/// <summary>
	/// Pass in an <c>InputStream</c> containing the data that shall be signed and return a list of detached
	/// signatures.
	/// </summary>
	/// <param name="inputStream">data to be signed</param>
	/// <returns>detached signatures</returns>
	/// <exception cref="PgpException">if signing fails</exception>
	/// <remarks>Throws <c>IOException</c> if something goes wrong processing the data</remarks>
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
