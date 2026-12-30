using System;

using Org.BouncyCastle.Asn1.X509;
using Org.BouncyCastle.Math;

namespace Org.BouncyCastle.Asn1.Esf
{
    partial class CrlIdentifier
    {

        /// <summary>Return an <see cref="CrlIdentifier"/> from a tagged object.</summary>
        /// <param name="taggedObject">The tagged object.</param>
        /// <param name="declaredExplicit">true if the tagging is explicit, false if implicit.</param>
        /// <returns>The <see cref="CrlIdentifier"/>.</returns>
        public static CrlIdentifier GetInstance(Asn1TaggedObject taggedObject, bool declaredExplicit) =>
            new CrlIdentifier(Asn1Sequence.GetInstance(taggedObject, declaredExplicit));

        /// <summary>Return an <see cref="CrlIdentifier"/> from the given element, if it is one.</summary>
        /// <param name="element">The element.</param>
        /// <returns>
        /// The <see cref="CrlIdentifier"/>, or null if <paramref name="element"/> is of another type.
        /// </returns>
        /// <exception cref="ArgumentNullException"><paramref name="element"/> is null.</exception>
        public static CrlIdentifier GetOptional(Asn1Encodable element)
        {
            if (element == null)
                throw new ArgumentNullException(nameof(element));

            if (element is CrlIdentifier crlIdentifier)
                return crlIdentifier;

            Asn1Sequence asn1Sequence = Asn1Sequence.GetOptional(element);
            if (asn1Sequence != null)
                return new CrlIdentifier(asn1Sequence);

            return null;
        }

        /// <summary>Return an <see cref="CrlIdentifier"/> from a tagged object.</summary>
        /// <param name="taggedObject">The tagged object.</param>
        /// <param name="declaredExplicit">true if the tagging is explicit, false if implicit.</param>
        /// <returns>The <see cref="CrlIdentifier"/>.</returns>
        public static CrlIdentifier GetTagged(Asn1TaggedObject taggedObject, bool declaredExplicit) =>
            new CrlIdentifier(Asn1Sequence.GetTagged(taggedObject, declaredExplicit));

        /// <summary>Create a new <see cref="CrlIdentifier"/>.</summary>
        /// <param name="crlIssuer">The crl issuer.</param>
        /// <param name="crlIssuedTime">The crl issued time.</param>
        public CrlIdentifier(X509Name crlIssuer, DateTime crlIssuedTime)
            : this(crlIssuer, crlIssuedTime, null)
        {
        }

        /// <summary>Create a new <see cref="CrlIdentifier"/>.</summary>
        /// <param name="crlIssuer">The crl issuer.</param>
        /// <param name="crlIssuedTime">The crl issued time.</param>
        /// <param name="crlNumber">The crl number.</param>
        public CrlIdentifier(X509Name crlIssuer, DateTime crlIssuedTime, BigInteger crlNumber)
            : this(crlIssuer, Rfc5280Asn1Utilities.CreateUtcTime(crlIssuedTime), crlNumber)
        {
        }

        /// <summary>Gets the crl issued time object.</summary>
        public Asn1UtcTime CrlIssuedTimeObject => crlIssuedTime;

        /// <summary>Gets the crl number object.</summary>
        public DerInteger CrlNumberObject => crlNumber;
    }
}
