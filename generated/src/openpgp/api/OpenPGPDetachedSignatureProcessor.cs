namespace Org.BouncyCastle.Bcpg.OpenPgp.Api;

using Org.BouncyCastle.Sharpen;
using BcpgInputStream = Org.BouncyCastle.Bcpg.BcpgInputStream;
using KeyIdentifier = Org.BouncyCastle.Bcpg.KeyIdentifier;
using PgpException = Org.BouncyCastle.Bcpg.OpenPgp.PgpException;
using PgpObjectFactory = Org.BouncyCastle.Bcpg.OpenPgp.PgpObjectFactory;
using PgpSignature = Org.BouncyCastle.Bcpg.OpenPgp.PgpSignature;
using PgpSignatureException = Org.BouncyCastle.Bcpg.OpenPgp.PgpSignatureException;
using PgpSignatureList = Org.BouncyCastle.Bcpg.OpenPgp.PgpSignatureList;
using PgpUtil = Org.BouncyCastle.Bcpg.OpenPgp.PgpUtil;

/// <summary>High-Level Processor for Messages Signed Using Detached OpenPGP Signatures.</summary>
/// <remarks>
/// To use this class, first instantiate the processor, optionally passing in a concrete
/// <see cref="OpenPgpImplementation"/> and <see cref="IOpenPgpPolicy"/>.
/// Then, pass in any detached signatures you want to verify using <see cref="OpenPgpDetachedSignatureProcessor.AddSignatures"/>.
/// Next, provide the expected issuers <see cref="OpenPgpCertificate">OpenPGPCertificates</see> for signature
/// verification using <see cref="OpenPgpDetachedSignatureProcessor.AddVerificationCertificate"/>.
/// Signatures for which no certificate was provided, and certificates for which no signature was added,
/// are ignored.
/// Optionally, you can specify a validity date range for the signatures using
/// <see cref="OpenPgpDetachedSignatureProcessor.VerifyNotBefore"/> and <see cref="OpenPgpDetachedSignatureProcessor.VerifyNotAfter"/>.
/// Signatures outside this range will be ignored as invalid.
/// Lastly, provide an <c>InputStream</c> containing the original plaintext data, over which you want to
/// verify the detached signatures using <see cref="OpenPgpDetachedSignatureProcessor.Process"/>.
/// As a result you will receive a list containing all processed
/// <see cref="OpenPgpSignature.OpenPgpDocumentSignature">OpenPGPDocumentSignatures</see>.
/// For these, you can check validity by calling <see cref="OpenPgpSignature.OpenPgpDocumentSignature.IsValid"/>.
/// </remarks>
public partial class OpenPgpDetachedSignatureProcessor {
	private readonly OpenPgpImplementation implementation;

	private readonly IOpenPgpPolicy policy;

	private readonly OpenPgpKeyMaterialPool.OpenPgpCertificatePool certificatePool = new OpenPgpKeyMaterialPool.OpenPgpCertificatePool();

	private readonly List<PgpSignature> pgpSignatures = new ArrayList<PgpSignature>();

	private Date verifyNotAfter = new Date();

	// now
	private Date verifyNotBefore = new Date(0L);

	// beginning of time
	private OpenPgpMessageProcessor.IPgpExceptionCallback exceptionCallback = null;

	/// <summary>
	/// Instantiate a signature processor using the default <see cref="OpenPgpImplementation"/> and its <see cref="IOpenPgpPolicy"/>.
	/// </summary>
	public OpenPgpDetachedSignatureProcessor() : this(OpenPgpImplementation.Instance) {
	}

	/// <summary>
	/// Instantiate a signature processor using a custom <see cref="OpenPgpImplementation"/> and its <see cref="IOpenPgpPolicy"/>.
	/// </summary>
	/// <param name="implementation">custom OpenPGP implementation</param>
	public OpenPgpDetachedSignatureProcessor(OpenPgpImplementation implementation) : this(implementation, implementation.Policy()) {
	}

	/// <summary>
	/// Instantiate a signature processor using a custom <see cref="OpenPgpImplementation"/> and custom <see cref="IOpenPgpPolicy"/>.
	/// </summary>
	/// <param name="implementation">custom OpenPGP implementation</param>
	/// <param name="policy">custom OpenPGP policy</param>
	public OpenPgpDetachedSignatureProcessor(OpenPgpImplementation implementation, IOpenPgpPolicy policy) {
		this.implementation = implementation;
		this.policy = policy;
	}

	/// <summary>
	/// Read one or more <see cref="PgpSignature">detached signatures</see> from the provided <c>InputStream</c> and
	/// add them to the processor.
	/// </summary>
	/// <param name="inputStream">input stream of armored or unarmored detached OpenPGP signatures</param>
	/// <returns>this</returns>
	/// <remarks>Throws <c>IOException</c> if something goes wrong reading from the stream</remarks>
	public virtual OpenPgpDetachedSignatureProcessor AddSignatures(InputStream inputStream) {
		InputStream decoderStream = PgpUtil.GetDecoderStream(inputStream);
		BcpgInputStream pIn = BcpgInputStream.Wrap(decoderStream);
		PgpObjectFactory objFac = implementation.PgpObjectFactory(pIn);
		object next;
		while ((next = objFac.NextObject()) != null) {
			if (next is PgpSignatureList) {
				AddSignatures((PgpSignatureList)next);
			}
			else if (next is PgpSignature) {
				AddSignature((PgpSignature)next);
			}
		}
		return this;
	}

	/// <summary>
	/// Add one or more <see cref="PgpSignature">detached signatures</see> from the given <see cref="PgpSignatureList"/> to the
	/// processor.
	/// </summary>
	/// <param name="signatures">detached signature list</param>
	/// <returns>this</returns>
	public virtual OpenPgpDetachedSignatureProcessor AddSignatures(PgpSignatureList signatures) {
		for (Iterator<PgpSignature> it = signatures.Iterator(); it.HasNext(); ) {
			AddSignature(it.Next());
		}
		return this;
	}

	/// <summary>Add a single <see cref="PgpSignature">detached signature</see> to the processor.</summary>
	/// <param name="signature">detached signature</param>
	/// <returns>this</returns>
	public virtual OpenPgpDetachedSignatureProcessor AddSignature(PgpSignature signature) {
		pgpSignatures.Add(signature);
		return this;
	}

	/// <summary>Add an issuers <see cref="OpenPgpCertificate"/> for signature verification.</summary>
	/// <param name="certificate">OpenPGP certificate</param>
	/// <returns>this</returns>
	public virtual OpenPgpDetachedSignatureProcessor AddVerificationCertificate(OpenPgpCertificate certificate) {
		this.certificatePool.AddItem(certificate);
		return this;
	}

	/// <summary>Reject detached signatures made before</summary>
	/// <param name="date">date</param>
	/// <returns>this</returns>
	/// <remarks>
	/// <code>date</code>.
	/// By default, this value is set to the beginning of time.
	/// </remarks>
	public virtual OpenPgpDetachedSignatureProcessor VerifyNotBefore(Date date) {
		this.verifyNotBefore = date;
		return this;
	}

	/// <summary>Reject detached signatures made after the given</summary>
	/// <param name="date">date</param>
	/// <returns>this</returns>
	/// <remarks>
	/// <code>date</code>.
	/// By default, this value is set to the current time at instantiation time, in order to prevent
	/// verification of signatures from the future.
	/// </remarks>
	public virtual OpenPgpDetachedSignatureProcessor VerifyNotAfter(Date date) {
		this.verifyNotAfter = date;
		return this;
	}

	/// <summary>
	/// Process the plaintext data from the given <c>InputStream</c> and return a list of processed
	/// detached signatures.
	/// Note: This list will NOT contain any malformed signatures, or signatures for which no verification key was found.
	/// Correctness of these signatures can be checked via <see cref="OpenPgpSignature.OpenPgpDocumentSignature.IsValid"/>.
	/// </summary>
	/// <param name="inputStream">data over which the detached signatures are calculated</param>
	/// <returns>list of processed detached signatures</returns>
	/// <remarks>Throws <c>IOException</c> if the data cannot be processed</remarks>
	public virtual List<OpenPgpSignature.OpenPgpDocumentSignature> Process(InputStream inputStream) {
		List<OpenPgpSignature.OpenPgpDocumentSignature> documentSignatures = new ArrayList<OpenPgpSignature.OpenPgpDocumentSignature>();
		for (Iterator<object> it = pgpSignatures.Iterator(); it.HasNext(); ) {
			PgpSignature signature = (PgpSignature)it.Next();
			// Match up signatures with certificates
			KeyIdentifier identifier = OpenPgpSignature.GetMostExpressiveIdentifier(signature.KeyIdentifiers);
			if (identifier == null) {
				// Missing issuer -> ignore sig
				continue;
			}
			OpenPgpCertificate certificate = certificatePool.Provide(identifier);
			if (certificate == null) {
				// missing cert -> ignore sig
				continue;
			}
			OpenPgpCertificate.OpenPgpComponentKey signingKey = certificate.GetKey(identifier);
			if (signingKey == null) {
				// unbound signing subkey -> ignore sig
				continue;
			}
			// Initialize signatures with verification key
			try {
				signature.Init(implementation.PgpContentVerifierBuilderProvider(), signingKey.PGPPublicKey);
			}
			catch (PgpException e) {
				if (exceptionCallback != null) {
					exceptionCallback.OnException(e);
				}
				continue;
			}
			OpenPgpSignature.OpenPgpDocumentSignature sig = new OpenPgpSignature.OpenPgpDocumentSignature(signature, signingKey);
			try {
				// sanitize signature (required subpackets, check algorithm policy...)
				sig.Sanitize(signingKey, policy);
			}
			catch (PgpSignatureException e) {
				if (exceptionCallback != null) {
					exceptionCallback.OnException(e);
				}
				continue;
			}
			// check allowed date range
			if (!sig.CreatedInBounds(verifyNotBefore, verifyNotAfter)) {
				continue;
			}
			// sig qualifies for further processing :)
			documentSignatures.Add(sig);
		}
		// Process plaintext
		byte[] buf = new byte[2048];
		int r;
		while ((r = inputStream.ReadInto(buf)) != -1) {
			for (Iterator<object> it = documentSignatures.Iterator(); it.HasNext(); ) {
				((OpenPgpSignature.OpenPgpDocumentSignature)it.Next()).Signature.Update(buf, 0, r);
			}
		}
		// Verify signatures
		for (Iterator<object> it = documentSignatures.Iterator(); it.HasNext(); ) {
			try {
				// verify the signature. Correctness can be checked via
				((OpenPgpSignature.OpenPgpDocumentSignature)it.Next()).Verify();
			}
			catch (PgpException e) {
				if (exceptionCallback != null) {
					exceptionCallback.OnException(e);
				}
			}
		}
		return documentSignatures;
	}

	/// <summary>
	/// Add a callback to which any OpenPGP-related exceptions are forwarded.
	/// Useful for debugging purposes.
	/// </summary>
	/// <param name="callback">callback</param>
	/// <returns>this</returns>
	public virtual OpenPgpDetachedSignatureProcessor SetExceptionCallback(OpenPgpMessageProcessor.IPgpExceptionCallback callback) {
		this.exceptionCallback = callback;
		return this;
	}
}
