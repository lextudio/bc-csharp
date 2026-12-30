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

	/*
	 * Encode this {@link NewSessionTicket} to an {@link OutputStream}.
	 *
	 * @param output the {@link OutputStream} to encode to.
	 * @throws IOException
	 */
	public virtual void Encode(System.IO.Stream output) {
		OutputStream output_ = Org.BouncyCastle.Sharpen.OutputStream.From(output);
		TlsUtilities.WriteUint32(ticketLifetimeHint, output_);
		TlsUtilities.WriteOpaque16(ticket, output_);
	}

	/*
	 * Parse a {@link NewSessionTicket} from an {@link InputStream}.
	 *
	 * @param input the {@link InputStream} to parse from.
	 * @return a {@link NewSessionTicket} object.
	 * @throws IOException
	 */
	public static NewSessionTicket Parse(System.IO.Stream input) {
		InputStream input_ = Org.BouncyCastle.Sharpen.InputStream.From(input);
		long ticketLifetimeHint = TlsUtilities.ReadUint32(input_);
		byte[] ticket = TlsUtilities.ReadOpaque16(input_);
		return new NewSessionTicket(ticketLifetimeHint, ticket);
	}
}
