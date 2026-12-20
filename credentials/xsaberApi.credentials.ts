import type { IAuthenticateGeneric, ICredentialType, INodeProperties } from 'n8n-workflow';

/**
 * Connection to the Nextcloud instance that hosts your xSaber notes,
 * plus the xSaber *encryption* password used to encrypt them.
 *
 * xSaber uses a dual-password system:
 *  - the Nextcloud password only guards the WebDAV connection
 *  - the encryption password is what actually protects the legacy (.sba) notes
 *
 * `.xsb` (xSaber Bundle) files are post-quantum encrypted instead, keyed to the device's
 * ML-KEM-768 identity: reading them needs that identity's *private* key, which the device
 * exports from its identity file (`files/xsb_identity.kem`) — see the xsbIdentityKey field.
 */
export class XsaberApi implements ICredentialType {
	name = 'xsaberApi';

	displayName = 'xSaber API';

	documentationUrl = 'https://github.com/Sergey842248/n8n-nodes-xsaber';

	properties: INodeProperties[] = [
		{
			displayName: 'Nextcloud URL',
			name: 'nextcloudUrl',
			type: 'string',
			default: 'https://cloud.example.com',
			required: true,
			placeholder: 'https://cloud.example.com',
			hint: 'Base URL of your Nextcloud instance, without any path.',
		},
		{
			displayName: 'Username or User ID',
			name: 'username',
			type: 'string',
			default: '',
			required: true,
		},
		{
			displayName: 'Password or App Password',
			name: 'password',
			type: 'string',
			typeOptions: { password: true },
			default: '',
			required: true,
			hint: 'Your Nextcloud password, or (recommended) an app password created in Nextcloud → Settings → Security.',
		},
		{
			displayName: 'xSaber Encryption Password',
			name: 'encryptionPassword',
			type: 'string',
			typeOptions: { password: true },
			default: '',
			required: true,
			hint: 'The encryption password you chose the first time you logged into xSaber. It is NOT your Nextcloud password. Without it no .sbe note can be decrypted (its key is derived from this password).',
		},
		{
			displayName: 'xSaber .xsb Identity Key',
			name: 'xsbIdentityKey',
			type: 'string',
			typeOptions: { password: true },
			default: '',
			required: false,
			placeholder: '4800-character hex (2400-byte ML-KEM-768 private key)',
			hint:
				'Only needed for .xsb (xSaber Bundle) operations. The ML-KEM-768 *private* half of the device identity that wrote the .xsb files, exported from the device identity file (files/xsb_identity.kem in xSaber) as unbroken hex (4800 characters). .xsb files are keyed to the identity that wrote them: without this key they cannot be opened, and the app cannot export the key — it lives in the device keystore.',
		},
	];

	authenticate: IAuthenticateGeneric = {
		type: 'generic',
		properties: {
			auth: {
				username: '={{$credentials.username}}',
				password: '={{$credentials.password}}',
			},
		},
	};
}

// n8n's package loader resolves the exported constructor by the credential file's basename (`xsaberApi`).
export { XsaberApi as xsaberApi };