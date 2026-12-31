namespace Org.BouncyCastle.Asn1.Eac;

using Org.BouncyCastle.Sharpen;

public partial class EacTags {
	private EacTags() {
	}

	public const int CountryCodeNationalData = 0x01;

	public const int IssuerIdentificationNumber = 0x02;

	//0x42;
	public const int CardServiceData = 0x03;

	public const int InitialAccessData = 0x04;

	public const int CardIssuerData = 0x05;

	public const int PreIssuingData = 0x06;

	public const int CardCapabilities = 0x07;

	public const int StatusInformation = 0x08;

	public const int ExtendedHeaderList = 0x0D;

	public const int ApplicationIdentifier = 0x0F;

	public const int ApplicationLabel = 0x10;

	public const int FileReference = 0x11;

	// 0x51
	public const int CommandToPerform = 0x12;

	public const int DiscretionaryData = 0x13;

	public const int OffsetDataObject = 0x14;

	public const int Track1Application = 0x16;

	public const int Track2Application = 0x17;

	public const int Track3Application = 0x18;

	public const int CardExpirationData = 0x19;

	public const int PrimaryAccountNumber = 0x1A;

	// PAN
	public const int Name = 0x1B;

	public const int TagList = 0x1C;

	public const int HeaderList = 0x1D;

	public const int LoginData = 0x1E;

	public const int CardholderName = 0x20;

	// 0x5F20;
	public const int Track1Card = 0x21;

	public const int Track2Card = 0x22;

	public const int Track3Card = 0x23;

	public const int ApplicationExpirationDate = 0x24;

	// 0x5F24;
	public const int ApplicationEffectiveDate = 0x25;

	// 0x5F25;
	public const int CardEffectiveDate = 0x26;

	public const int InterchangeControl = 0x27;

	public const int CountryCode = 0x28;

	public const int InterchangeProfile = 0x29;

	// 0x5F29;
	public const int CurrencyCode = 0x2A;

	public const int DateOfBirth = 0x2B;

	public const int CardholderNationality = 0x2C;

	public const int LanguagePreferences = 0x2D;

	public const int CardholderBiometricData = 0x2E;

	public const int PinUsagePolicy = 0x2F;

	public const int ServiceCode = 0x30;

	public const int TransactionCounter = 0x32;

	public const int TransactionDate = 0x33;

	public const int CardSequenceNumber = 0x34;

	public const int Sex = 0x35;

	public const int CurrencyExponent = 0x36;

	public const int StaticInternalAuthentificationOneStep = 0x37;

	// 0x5F37;
	public const int Signature = 0x37;

	// 0x5F37
	public const int StaticInternalAuthentificationFirstData = 0x38;

	// 0x5F38
	public const int StaticInternalAuthentificationSecondData = 0x39;

	// 0x5F39
	public const int DynamicInternalAuthentification = 0x3A;

	// 0x5F3A
	public const int DynamicExternalAuthentification = 0x3B;

	// 0x5F3B
	public const int DynamicMutualAuthentification = 0x3C;

	// 0x5F3C
	public const int CardholderPortraitImage = 0x40;

	// 0x5F40
	public const int ElementList = 0x41;

	// 0x5F41
	public const int Address = 0x42;

	// 0x5F42
	public const int CardholderHandwrittenSignature = 0x43;

	// 0x5F43
	public const int ApplicationImage = 0x44;

	// 0x5F44
	public const int DisplayImage = 0x45;

	// 0x5F45
	public const int Timer = 0x46;

	// 0x5F46
	public const int MessageReference = 0x47;

	// 0x5F47
	public const int CardholderPrivateKey = 0x48;

	// 0x5F48
	public const int CardholderPublicKey = 0x49;

	// 0x5F49
	public const int CertificationAuthorityPublicKey = 0x4A;

	// 0x5F4A
	public const int Deprecated = 0x4B;

	// 0x5F4B
	public const int CertificateHolderAuthorization = 0x4C;

	// 0x5F4C Not yet defined in iso7816. The allocation is requested
	public const int IntegratedCircuitManufacturerId = 0x4D;

	// 0x5F4D
	public const int CertificateContent = 0x4E;

	// 0x5F4E
	public const int UniformResourceLocator = 0x50;

	// 0x5F50
	public const int AnswerToReset = 0x51;

	// 0x5F51
	public const int HistoricalBytes = 0x52;

	// 0x5F52
	public const int DigitalSignature = 0x3D;

	// 0x5F3D
	public const int ApplicationTemplate = 0x01;

	// 0x61
	public const int FcpTemplate = 0x02;

	// 0x62
	public const int Wrapper = 0x03;

	// 0x63
	public const int FmdTemplate = 0x04;

	// 0x64
	public const int CardholderRelativeData = 0x05;

	// 0x65
	public const int CardData = 0x06;

	// 0x66
	public const int AuthentificationData = 0x07;

	// 0x67
	public const int SpecialUserRequirements = 0x08;

	// 0x68
	public const int LoginTemplate = 0x0A;

	// 0x6A
	public const int QualifiedName = 0x0B;

	// 0x6B
	public const int CardholderImageTemplate = 0x0C;

	// 0x6C
	public const int ApplicationImageTemplate = 0x0D;

	// 0x6D
	public const int ApplicationRelatedData = 0x0E;

	// 0x6E
	public const int FciTemplate = 0x0F;

	// 0x6F
	public const int DiscretionaryDataObjects = 0x13;

	// 0x73
	public const int CompatibleTagAllocationAuthority = 0x18;

	// 0x78
	public const int CoexistantTagAllocationAuthority = 0x19;

	// 0x79
	public const int SecuritySupportTemplate = 0x1A;

	// 0x7A
	public const int SecurityEnvironmentTemplate = 0x1B;

	// 0x7B
	public const int DynamicAuthentificationTemplate = 0x1C;

	// 0x7C
	public const int SecureMessagingTemplate = 0x1D;

	// 0x7D
	public const int NonInterindustryDataObjectNestingTemplate = 0x1E;

	// 0x7E
	public const int DisplayControl = 0x20;

	// 0x7F20
	public const int CardholderCertificate = 0x21;

	// 0x7F21;
	public const int CvCertificate = 0x21;

	// 0x7F21;
	public const int CardholerRequirementsIncludedFeatures = 0x22;

	// 0x7F22;
	public const int CardholerRequirementsExcludedFeatures = 0x23;

	// 0x7F23;
	public const int BiometricDataTemplate = 0x2E;

	// 0x7F2E;
	public const int DigitalSignatureBlock = 0x3D;

	// 0x7F3D;
	public const int CardholderPrivateKeyTemplate = 0x48;

	// 0x7F48;
	public const int CardholderPublicKeyTemplate = 0x49;

	// 0x7F49;
	public const int CertificateHolderAuthorizationTemplate = 0x4C;

	// 0x7F4C;
	public const int CertificateContentTemplate = 0x4E;

	// 0x7F4E;
	public const int CertificateBody = 0x4E;

	// 0x7F4E;
	public const int BiometricInformationTemplate = 0x00;

	// 0x60
	public const int BiometricInformationGroupTemplate = 0x01;
}
