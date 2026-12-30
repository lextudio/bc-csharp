namespace Org.BouncyCastle.Tls;

using Org.BouncyCastle.Sharpen;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using Extensions = Org.BouncyCastle.Asn1.X509.Extensions;
using IAsn1Encoding = Org.BouncyCastle.Asn1.IAsn1Encoding;
using ResponderID = Org.BouncyCastle.Asn1.Ocsp.ResponderID;
using Streams = Org.BouncyCastle.Utilities.IO.Streams;

/*
 * RFC 3546 3.6
 */
public partial class OcspStatusRequest {
	protected Vector<object> responderIDList;

	protected Extensions requestExtensions;

	/*
	 * @param responderIDList
	 *            a {@link Vector} of {@link ResponderID}, specifying the list of trusted OCSP
	 *            responders. An empty list has the special meaning that the responders are
	 *            implicitly known to the server - e.g., by prior arrangement.
	 * @param requestExtensions
	 *            OCSP request extensions. A null value means that there are no extensions.
	 */
	public OcspStatusRequest(System.Collections.Generic.IList<global::Org.BouncyCastle.Asn1.Ocsp.ResponderID> responderIDList, global::Org.BouncyCastle.Asn1.X509.X509Extensions requestExtensions) {
		Vector<object> responderIDList_ = Org.BouncyCastle.Sharpen.NetCollections.From(responderIDList, (Vector<object>)null);
		Extensions requestExtensions_ = Extensions.GetInstance(requestExtensions);
		this.responderIDList = responderIDList_;
		this.requestExtensions = requestExtensions_;
	}

	/*
	 * @return a {@link Vector} of {@link ResponderID}
	 */
	public virtual System.Collections.Generic.IList<global::Org.BouncyCastle.Asn1.Ocsp.ResponderID> ResponderIDList {
		get {
			return Org.BouncyCastle.Sharpen.NetCollections.ToList<global::Org.BouncyCastle.Asn1.Ocsp.ResponderID>(responderIDList);
		}
	}

	/*
	 * @return OCSP request extensions
	 */
	public virtual global::Org.BouncyCastle.Asn1.X509.X509Extensions RequestExtensions {
		get {
			return global::Org.BouncyCastle.Asn1.X509.X509Extensions.GetInstance(requestExtensions);
		}
	}

	/*
	 * Encode this {@link OCSPStatusRequest} to an {@link OutputStream}.
	 *
	 * @param output
	 *            the {@link OutputStream} to encode to.
	 * @throws IOException
	 */
	public virtual void Encode(System.IO.Stream output) {
		OutputStream output_ = Org.BouncyCastle.Sharpen.OutputStream.From(output);
		if (responderIDList == null || responderIDList.IsEmpty()) {
			TlsUtilities.WriteUint16(0, output_);
		}
		else {
			ByteArrayOutputStream buf = new ByteArrayOutputStream();
			for (int i = 0; i < responderIDList.Size(); ++i) {
				ResponderID responderID = (ResponderID)responderIDList.ElementAt(i);
				byte[] derEncoding = responderID.GetEncoded(IAsn1Encoding.DER);
				TlsUtilities.WriteOpaque16(derEncoding, buf);
			}
			TlsUtilities.CheckUint16(buf.Size());
			TlsUtilities.WriteUint16(buf.Size(), output_);
			Streams.WriteBufTo(buf, output_);
		}
		if (requestExtensions == null) {
			TlsUtilities.WriteUint16(0, output_);
		}
		else {
			byte[] derEncoding = requestExtensions.GetEncoded(IAsn1Encoding.DER);
			TlsUtilities.CheckUint16(derEncoding.Length);
			TlsUtilities.WriteUint16(derEncoding.Length, output_);
			output_.Write(derEncoding);
		}
	}

	/*
	 * Parse an {@link OCSPStatusRequest} from an {@link InputStream}.
	 *
	 * @param input
	 *            the {@link InputStream} to parse from.
	 * @return an {@link OCSPStatusRequest} object.
	 * @throws IOException
	 */
	public static OcspStatusRequest Parse(System.IO.Stream input) {
		InputStream input_ = Org.BouncyCastle.Sharpen.InputStream.From(input);
		Vector<object> responderIDList = new Vector<object>();
		{
			byte[] data = TlsUtilities.ReadOpaque16(input_);
			if (data.Length > 0) {
				ByteArrayInputStream buf = new ByteArrayInputStream(data);
				do {
					byte[] derEncoding = TlsUtilities.ReadOpaque16(buf, 1);
					Asn1Object asn1 = TlsUtilities.ReadAsn1Object(derEncoding);
					ResponderID responderID = ResponderID.GetInstance(asn1);
					TlsUtilities.RequireDerEncoding(responderID, derEncoding);
					responderIDList.AddElement(responderID);
				} while (buf.Available() > 0);
			}
		}
		Extensions requestExtensions = null;
		{
			byte[] derEncoding = TlsUtilities.ReadOpaque16(input_);
			if (derEncoding.Length > 0) {
				Asn1Object asn1 = TlsUtilities.ReadAsn1Object(derEncoding);
				Extensions extensions = Extensions.GetInstance(asn1);
				TlsUtilities.RequireDerEncoding(extensions, derEncoding);
				requestExtensions = extensions;
			}
		}
		return new OcspStatusRequest(Org.BouncyCastle.Sharpen.NetCollections.ToList<global::Org.BouncyCastle.Asn1.Ocsp.ResponderID>(responderIDList), global::Org.BouncyCastle.Asn1.X509.X509Extensions.GetInstance(requestExtensions));
	}
}
