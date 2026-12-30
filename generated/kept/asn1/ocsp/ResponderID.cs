using System;

using Org.BouncyCastle.Asn1.X509;

namespace Org.BouncyCastle.Asn1.Ocsp
{
    partial class ResponderID
    {

        /// <summary>Return an <see cref="ResponderID"/> from the given element, if it is one.</summary>
        /// <param name="element">The element.</param>
        /// <returns>The <see cref="ResponderID"/>, or null if <paramref name="element"/> is of another type.</returns>
        /// <exception cref="ArgumentNullException"><paramref name="element"/> is null.</exception>
        public static ResponderID GetOptional(Asn1Encodable element)
        {
            if (element == null)
                throw new ArgumentNullException(nameof(element));

            if (element is ResponderID responderID)
                return responderID;

            Asn1TaggedObject taggedObject = Asn1TaggedObject.GetOptional(element);
            if (taggedObject != null)
            {
                if (taggedObject.HasContextTag(1))
                    return new ResponderID(X509Name.GetTagged(taggedObject, true));

                if (taggedObject.HasContextTag(2))
                    return new ResponderID(Asn1OctetString.GetTagged(taggedObject, true));
            }

            // TODO[api] Remove this handler
            if (element is Asn1OctetString asn1OctetString)
                return new ResponderID(asn1OctetString);

            // TODO[api] Remove this handler
            X509Name byName = X509Name.GetOptional(element);
            if (byName != null)
                return new ResponderID(byName);

            return null;
        }

        /// <summary>Return an <see cref="ResponderID"/> from a tagged object.</summary>
        /// <param name="taggedObject">The tagged object.</param>
        /// <param name="declaredExplicit">
        /// Must be true: an untagged CHOICE cannot be implicitly tagged.
        /// </param>
        /// <returns>The <see cref="ResponderID"/>.</returns>
        /// <exception cref="ArgumentException"><paramref name="declaredExplicit"/> is false.</exception>
        /// <exception cref="ArgumentNullException"><paramref name="taggedObject"/> is null.</exception>
        /// <exception cref="InvalidOperationException">
        /// <paramref name="taggedObject"/> is not explicitly tagged.
        /// </exception>
        public static ResponderID GetTagged(Asn1TaggedObject taggedObject, bool declaredExplicit) =>
            Asn1Utilities.GetTaggedChoice(taggedObject, declaredExplicit, GetInstance);
    }
}
