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

/*
 * High-Level Processor for Messages Signed Using Detached OpenPGP Signatures.
 * <p>
 * To use this class, first instantiate the processor, optionally passing in a concrete
 * {@link OpenPGPImplementation} and {@link OpenPGPPolicy}.
 * Then, pass in any detached signatures you want to verify using {@link #addSignatures(InputStream)}.
 * Next, provide the expected issuers {@link OpenPGPCertificate OpenPGPCertificates} for signature
 * verification using {@link #addVerificationCertificate(OpenPGPCertificate)}.
 * Signatures for which no certificate was provided, and certificates for which no signature was added,
 * are ignored.
 * Optionally, you can specify a validity date range for the signatures using
 * {@link #verifyNotBefore(Date)} and {@link #verifyNotAfter(Date)}.
 * Signatures outside this range will be ignored as invalid.
 * Lastly, provide an {@link InputStream} containing the original plaintext data, over which you want to
 * verify the detached signatures using {@link #process(InputStream)}.
 * As a result you will receive a list containing all processed
 * {@link OpenPGPSignature.OpenPGPDocumentSignature OpenPGPDocumentSignatures}.
 * For these, you can check validity by calling {@link OpenPGPSignature.OpenPGPDocumentSignature#isValid()}.
 */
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

	/*
	 * Instantiate a signature processor using the default {@link OpenPGPImplementation} and its {@link OpenPGPPolicy}.
	 */
	public OpenPgpDetachedSignatureProcessor() : this(OpenPgpImplementation.GetInstance()) {
	}

	/*
	 * Instantiate a signature processor using a custom {@link OpenPGPImplementation} and its {@link OpenPGPPolicy}.
	 *
	 * @param implementation custom OpenPGP implementation
	 */
	public OpenPgpDetachedSignatureProcessor(OpenPgpImplementation implementation) : this(implementation, implementation.Policy()) {
	}

	/*
	 * Instantiate a signature processor using a custom {@link OpenPGPImplementation} and custom {@link OpenPGPPolicy}.
	 *
	 * @param implementation custom OpenPGP implementation
	 * @param policy         custom OpenPGP policy
	 */
	public OpenPgpDetachedSignatureProcessor(OpenPgpImplementation implementation, IOpenPgpPolicy policy) {
		this.implementation = implementation;
		this.policy = policy;
	}

	/*
	 * Read one or more {@link PGPSignature detached signatures} from the provided {@link InputStream} and
	 * add them to the processor.
	 *
	 * @param inputStream input stream of armored or unarmored detached OpenPGP signatures
	 * @return this
	 * @throws IOException if something goes wrong reading from the stream
	 */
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

	/*
	 * Add one or more {@link PGPSignature detached signatures} from the given {@link PGPSignatureList} to the
	 * processor.
	 *
	 * @param signatures detached signature list
	 * @return this
	 */
	public virtual OpenPgpDetachedSignatureProcessor AddSignatures(PgpSignatureList signatures) {
		for (Iterator<PgpSignature> it = signatures.Iterator(); it.HasNext(); ) {
			AddSignature(it.Next());
		}
		return this;
	}

	/*
	 * Add a single {@link PGPSignature detached signature} to the processor.
	 *
	 * @param signature detached signature
	 * @return this
	 */
	public virtual OpenPgpDetachedSignatureProcessor AddSignature(PgpSignature signature) {
		pgpSignatures.Add(signature);
		return this;
	}

	/*
	 * Add an issuers {@link OpenPGPCertificate} for signature verification.
	 *
	 * @param certificate OpenPGP certificate
	 * @return this
	 */
	public virtual OpenPgpDetachedSignatureProcessor AddVerificationCertificate(OpenPgpCertificate certificate) {
		this.certificatePool.AddItem(certificate);
		return this;
	}

	/*
	 * Reject detached signatures made before <pre>date</pre>.
	 * By default, this value is set to the beginning of time.
	 *
	 * @param date date
	 * @return this
	 */
	public virtual OpenPgpDetachedSignatureProcessor VerifyNotBefore(Date date) {
		this.verifyNotBefore = date;
		return this;
	}

	/*
	 * Reject detached signatures made after the given <pre>date</pre>.
	 * By default, this value is set to the current time at instantiation time, in order to prevent
	 * verification of signatures from the future.
	 *
	 * @param date date
	 * @return this
	 */
	public virtual OpenPgpDetachedSignatureProcessor VerifyNotAfter(Date date) {
		this.verifyNotAfter = date;
		return this;
	}

	/*
	 * Process the plaintext data from the given {@link InputStream} and return a list of processed
	 * detached signatures.
	 * Note: This list will NOT contain any malformed signatures, or signatures for which no verification key was found.
	 * Correctness of these signatures can be checked via {@link OpenPGPSignature.OpenPGPDocumentSignature#isValid()}.
	 *
	 * @param inputStream data over which the detached signatures are calculated
	 * @return list of processed detached signatures
	 * @throws IOException if the data cannot be processed
	 */
	public virtual List<OpenPgpSignature.OpenPgpDocumentSignature> Process(InputStream inputStream) {
		List<OpenPgpSignature.OpenPgpDocumentSignature> documentSignatures = new ArrayList<OpenPgpSignature.OpenPgpDocumentSignature>();
		for (Iterator<object> it = pgpSignatures.Iterator(); it.HasNext(); ) {
			PgpSignature signature = (PgpSignature)it.Next();
			// Match up signatures with certificates
			KeyIdentifier identifier = OpenPgpSignature.GetMostExpressiveIdentifier(signature.GetKeyIdentifiers());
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
				signature.Init(implementation.PgpContentVerifierBuilderProvider(), signingKey.GetPGPPublicKey());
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
				((OpenPgpSignature.OpenPgpDocumentSignature)it.Next()).GetSignature().Update(buf, 0, r);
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

	/*
	 * Add a callback to which any OpenPGP-related exceptions are forwarded.
	 * Useful for debugging purposes.
	 *
	 * @param callback callback
	 * @return this
	 */
	public virtual OpenPgpDetachedSignatureProcessor SetExceptionCallback(OpenPgpMessageProcessor.IPgpExceptionCallback callback) {
		this.exceptionCallback = callback;
		return this;
	}
}
