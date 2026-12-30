using System;

using Org.BouncyCastle.Asn1.X509;

namespace Org.BouncyCastle.Asn1.Crmf
{
    partial class PopoSigningKeyInput
    {

        /// <summary>Return an <see cref="PopoSigningKeyInput"/> from a tagged object.</summary>
        /// <param name="taggedObject">The tagged object.</param>
        /// <param name="declaredExplicit">true if the tagging is explicit, false if implicit.</param>
        /// <returns>The <see cref="PopoSigningKeyInput"/>.</returns>
        public static PopoSigningKeyInput GetInstance(Asn1TaggedObject taggedObject, bool declaredExplicit) =>
            new PopoSigningKeyInput(Asn1Sequence.GetInstance(taggedObject, declaredExplicit));

        /// <summary>Return an <see cref="PopoSigningKeyInput"/> from a tagged object.</summary>
        /// <param name="taggedObject">The tagged object.</param>
        /// <param name="declaredExplicit">true if the tagging is explicit, false if implicit.</param>
        /// <returns>The <see cref="PopoSigningKeyInput"/>.</returns>
        public static PopoSigningKeyInput GetTagged(Asn1TaggedObject taggedObject, bool declaredExplicit) =>
            new PopoSigningKeyInput(Asn1Sequence.GetTagged(taggedObject, declaredExplicit));

        /// <summary>
        /// The authentication information choice of the POPOSigningKeyInput structure of RFC 4211: a sender or a public
        /// key MAC.
        /// </summary>
        public sealed class AuthInfo
            : Asn1Encodable, IAsn1Choice
        {
            /// <summary>Return an <see cref="AuthInfo"/> from the given object.</summary>
            /// <param name="obj">
            /// An <see cref="AuthInfo"/>, an object from which one can be constructed, or null.
            /// </param>
            /// <returns>The <see cref="AuthInfo"/>, or null if <paramref name="obj"/> is null.</returns>
            public static AuthInfo GetInstance(object obj) => Asn1Utilities.GetInstanceChoice(obj, GetOptional);

            /// <summary>Return an <see cref="AuthInfo"/> from a tagged object.</summary>
            /// <param name="taggedObject">The tagged object.</param>
            /// <param name="declaredExplicit">true if the tagging is explicit, false if implicit.</param>
            /// <returns>The <see cref="AuthInfo"/>.</returns>
            public static AuthInfo GetInstance(Asn1TaggedObject taggedObject, bool declaredExplicit) =>
                Asn1Utilities.GetInstanceChoice(taggedObject, declaredExplicit, GetInstance);

            /// <summary>Return an <see cref="AuthInfo"/> from the given element, if it is one.</summary>
            /// <param name="element">The element.</param>
            /// <returns>The <see cref="AuthInfo"/>, or null if <paramref name="element"/> is of another type.</returns>
            /// <exception cref="ArgumentNullException"><paramref name="element"/> is null.</exception>
            public static AuthInfo GetOptional(Asn1Encodable element)
            {
                if (element == null)
                    throw new ArgumentNullException(nameof(element));

                if (element is AuthInfo authInfo)
                    return authInfo;

                Asn1TaggedObject sender = Asn1TaggedObject.GetContextOptional(element, 0);
                if (sender != null)
                    return new AuthInfo(GeneralName.GetTagged(sender, true));

                PKMacValue publicKeyMac = PKMacValue.GetOptional(element);
                if (publicKeyMac != null)
                    return new AuthInfo(publicKeyMac);

                return null;
            }

            /// <summary>Return an <see cref="AuthInfo"/> from a tagged object.</summary>
            /// <param name="taggedObject">The tagged object.</param>
            /// <param name="declaredExplicit">true if the tagging is explicit, false if implicit.</param>
            /// <returns>The <see cref="AuthInfo"/>.</returns>
            public static AuthInfo GetTagged(Asn1TaggedObject taggedObject, bool declaredExplicit) =>
                Asn1Utilities.GetTaggedChoice(taggedObject, declaredExplicit, GetInstance);

            private readonly GeneralName sender;
            private readonly PKMacValue publicKeyMAC;

            /// <summary>Create a new <see cref="AuthInfo"/>.</summary>
            /// <param name="sender">The sender.</param>
            public AuthInfo(GeneralName sender)
            {
                this.sender = sender ?? throw new ArgumentNullException(nameof(sender));
                publicKeyMAC = null;
            }

            /// <summary>Create a new <see cref="AuthInfo"/>.</summary>
            /// <param name="publicKeyMac">The public key mac.</param>
            public AuthInfo(PKMacValue publicKeyMac)
            {
                sender = null;
                publicKeyMAC = publicKeyMac ?? throw new ArgumentNullException(nameof(publicKeyMac));
            }

            /// <summary>Gets the public key mac.</summary>
            public PKMacValue PublicKeyMac => publicKeyMAC;

            /// <summary>Gets the sender.</summary>
            public GeneralName Sender => sender;

            /// <inheritdoc/>
            public override Asn1Object ToAsn1Object()
            {
                if (sender != null)
                {
                    return new DerTaggedObject(true, 0, sender);
                }
                else if (publicKeyMAC != null)
                {
                    return publicKeyMAC.ToAsn1Object();
                }
                else
                {
                    throw new InvalidOperationException();
                }
            }
        }
    }
}
