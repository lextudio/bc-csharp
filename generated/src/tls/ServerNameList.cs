namespace Org.BouncyCastle.Tls;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using Streams = Org.BouncyCastle.Utilities.IO.Streams;

public partial class ServerNameList {
	protected Vector<object> serverNameList;

	/// <param name="serverNameList">a <c>Vector</c> of <see cref="ServerName"/>.</param>
	public ServerNameList(System.Collections.Generic.IList<global::Org.BouncyCastle.Tls.ServerName> serverNameList) {
		Vector<object> serverNameList_ = Org.BouncyCastle.Sharpen.NetCollections.From(serverNameList, (Vector<object>)null);
		if (null == serverNameList_) {
			throw new System.ArgumentNullException(null, "'serverNameList' cannot be null");
		}
		this.serverNameList = serverNameList_;
	}

	/// <returns>a <c>Vector</c> of <see cref="ServerName"/>.</returns>
	public virtual Vector<object> GetServerNameList() {
		return serverNameList;
	}

	/// <summary>Encode this <see cref="ServerNameList"/> to an <c>OutputStream</c>.</summary>
	/// <param name="output">the <c>OutputStream</c> to encode to.</param>
	/// <remarks>Throws <c>IOException</c></remarks>
	public virtual void Encode(System.IO.Stream output) {
		OutputStream output_ = Org.BouncyCastle.Sharpen.OutputStream.From(output);
		ByteArrayOutputStream buf = new ByteArrayOutputStream();
		short[] nameTypesSeen = TlsUtilities.EmptyShorts;
		for (int i = 0; i < serverNameList.Size(); ++i) {
			ServerName entry = (ServerName)serverNameList.ElementAt(i);
			nameTypesSeen = CheckNameType(nameTypesSeen, entry.NameType);
			if (null == nameTypesSeen) {
				throw new TlsFatalAlert(AlertDescription.internal_error);
			}
			entry.Encode(buf);
		}
		TlsUtilities.CheckUint16(buf.Size());
		TlsUtilities.WriteUint16(buf.Size(), output_);
		Streams.WriteBufTo(buf, output_);
	}

	/// <summary>Parse a <see cref="ServerNameList"/> from an <c>InputStream</c>.</summary>
	/// <param name="input">the <c>InputStream</c> to parse from.</param>
	/// <returns>a <see cref="ServerNameList"/> object.</returns>
	/// <remarks>Throws <c>IOException</c></remarks>
	public static ServerNameList Parse(System.IO.Stream input) {
		InputStream input_ = Org.BouncyCastle.Sharpen.InputStream.From(input);
		byte[] data = TlsUtilities.ReadOpaque16(input_, 1);
		ByteArrayInputStream buf = new ByteArrayInputStream(data);
		short[] nameTypesSeen = TlsUtilities.EmptyShorts;
		Vector<object> server_name_list = new Vector<object>();
		while (buf.Available() > 0) {
			ServerName entry = ServerName.Parse(buf);
			nameTypesSeen = CheckNameType(nameTypesSeen, entry.NameType);
			if (null == nameTypesSeen) {
				throw new TlsFatalAlert(AlertDescription.illegal_parameter);
			}
			server_name_list.AddElement(entry);
		}
		return new ServerNameList(Org.BouncyCastle.Sharpen.NetCollections.ToList<global::Org.BouncyCastle.Tls.ServerName>(server_name_list));
	}

	private static short[] CheckNameType(short[] nameTypesSeen, short nameType) {
		// RFC 6066 3. The ServerNameList MUST NOT contain more than one name of the same NameType.
		if (Arrays.Contains(nameTypesSeen, nameType)) {
			return null;
		}
		return Arrays.Append(nameTypesSeen, nameType);
	}
}
