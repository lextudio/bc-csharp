namespace Org.BouncyCastle.Tls;

using Org.BouncyCastle.Sharpen;

public partial class NewSessionTicket {
	protected long ticketLifetimeHint;

	protected byte[] ticket;

	public NewSessionTicket(long ticketLifetimeHint, byte[] ticket) {
		this.ticketLifetimeHint = ticketLifetimeHint;
		this.ticket = ticket;
	}

	public virtual long TicketLifetimeHint {
		get {
			return ticketLifetimeHint;
		}
	}

	public virtual byte[] Ticket {
		get {
			return ticket;
		}
	}

	/// <summary>Encode this <see cref="NewSessionTicket"/> to an <c>OutputStream</c>.</summary>
	/// <param name="output">the <c>OutputStream</c> to encode to.</param>
	/// <remarks>Throws <c>IOException</c></remarks>
	public virtual void Encode(System.IO.Stream output) {
		OutputStream output_ = Org.BouncyCastle.Sharpen.OutputStream.From(output);
		TlsUtilities.WriteUint32(ticketLifetimeHint, output_);
		TlsUtilities.WriteOpaque16(ticket, output_);
	}

	/// <summary>Parse a <see cref="NewSessionTicket"/> from an <c>InputStream</c>.</summary>
	/// <param name="input">the <c>InputStream</c> to parse from.</param>
	/// <returns>a <see cref="NewSessionTicket"/> object.</returns>
	/// <remarks>Throws <c>IOException</c></remarks>
	public static NewSessionTicket Parse(System.IO.Stream input) {
		InputStream input_ = Org.BouncyCastle.Sharpen.InputStream.From(input);
		long ticketLifetimeHint = TlsUtilities.ReadUint32(input_);
		byte[] ticket = TlsUtilities.ReadOpaque16(input_);
		return new NewSessionTicket(ticketLifetimeHint, ticket);
	}
}
