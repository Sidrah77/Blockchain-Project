from flask import Flask, request, jsonify, render_template
from time import time
from flask_cors import CORS
from collections import OrderedDict
import binascii
import Crypto
from Crypto.PublicKey import RSA
from Crypto.Signature import PKCS1_v1_5
from Crypto.Hash import SHA
from uuid import uuid4
import json
import hashlib
import requests
from urllib.parse import urlparse
from audit import create_audit_event, validate_audit_event

MINING_SENDER = "The Blockchain"
MINING_REWARD = 1
MINING_DIFFICULTY = 2


class Blockchain:

    def __init__(self):
        self.transactions = []
        self.pending_events = []
        self.chain = []
        self.nodes = set()
        self.node_id = str(uuid4()).replace('-', '')

        # Create the genesis block
        self.create_block(0, '00')

    def register_node(self, node_url):
        parsed_url = urlparse(node_url)
        if parsed_url.netloc:
            self.nodes.add(parsed_url.netloc)
        elif parsed_url.path:
            self.nodes.add(parsed_url.path)
        else:
            raise ValueError('Invalid URL')

    def create_block(self, nonce, previous_hash):
        """Create a new blockchain block."""

        block = {
            'block_number': len(self.chain) + 1,
            'timestamp': time(),
            'transactions': self.transactions,
            'events': self.pending_events,
            'nonce': nonce,
            'previous_hash': previous_hash
        }

        self.transactions = []
        self.pending_events = []

        self.chain.append(block)

        return block

    def verify_transaction_signature(self, sender_public_key, signature, transaction):
        public_key = RSA.importKey(binascii.unhexlify(sender_public_key))
        verifier = PKCS1_v1_5.new(public_key)
        h = SHA.new(str(transaction).encode('utf8'))
        try:
            verifier.verify(h, binascii.unhexlify(signature))
            return True
        except ValueError:
            return False

    def add_audit_event(self, event):
        """Validate and add a medical audit event."""

        if not validate_audit_event(event):
            return False

        self.pending_events.append(event)

        return len(self.chain) + 1


    def mine_pending_events(self):
        """Create a new block containing pending audit events."""

        if not self.pending_events:
            return None

        previous_block = self.chain[-1]
        previous_hash = self.hash(previous_block)

        block = self.create_block(
            nonce=0,
            previous_hash=previous_hash
        )

        return block

    @staticmethod
    def valid_proof(transactions, last_hash, nonce, difficulty=MINING_DIFFICULTY):
        guess = (str(transactions) + str(last_hash) + str(nonce)).encode('utf8')
        h = hashlib.new('sha256')
        h.update(guess)
        guess_hash = h.hexdigest()
        return guess_hash[:difficulty] == '0' * difficulty

    def proof_of_work(self):
        last_block = self.chain[-1]
        last_hash = self.hash(last_block)
        nonce = 0
        while self.valid_proof(self.transactions, last_hash, nonce) is False:
            nonce += 1

        return nonce

    @staticmethod
    def hash(block):
        # We must to ensure that the Dictionary is ordered, otherwise we'll get inconsistent hashes
        block_string = json.dumps(block, sort_keys=True).encode('utf8')
        h = hashlib.new('sha256')
        h.update(block_string)
        return h.hexdigest()

    def resolve_conflicts(self):
        neighbours = self.nodes
        new_chain = None

        max_length = len(self.chain)
        for node in neighbours:
            response = requests.get('http://' + node + '/chain')
            if response.status_code == 200:
                length = response.json()['length']
                chain = response.json()['chain']

                if length > max_length and self.valid_chain(chain):
                    max_length = length
                    new_chain = chain

        if new_chain:
            self.chain = new_chain
            return True

        return False

    def valid_chain(self, chain):
        """Validate blockchain integrity and audit events."""

        if not chain:
            return False

        last_block = chain[0]

        for current_index in range(1, len(chain)):

            block = chain[current_index]

            # Check connection to previous block
            if block.get('previous_hash') != self.hash(last_block):
                return False

            # Validate medical audit events
            events = block.get('events', [])

            for event in events:
                if not validate_audit_event(event):
                    return False

            # Preserve validation for older cryptocurrency blocks
            transactions = block.get('transactions', [])

            if transactions:
                try:
                    transaction_elements = [
                        'sender_public_key',
                        'recipient_public_key',
                        'amount'
                    ]

                    mining_transactions = transactions[:-1]

                    mining_transactions = [
                        OrderedDict(
                            (key, transaction[key])
                            for key in transaction_elements
                        )
                        for transaction in mining_transactions
                    ]

                    if not self.valid_proof(
                        mining_transactions,
                        block['previous_hash'],
                        block['nonce'],
                        MINING_DIFFICULTY
                    ):
                        return False

                except (KeyError, TypeError):
                    return False

            last_block = block

        return True

    def submit_transaction(self, sender_public_key, recipient_public_key, signature, amount):
        transaction = OrderedDict({
            'sender_public_key': sender_public_key,
            'recipient_public_key': recipient_public_key,
            'amount': amount
        })

        # Reward for mining a block
        if sender_public_key == MINING_SENDER:
            self.transactions.append(transaction)
            return len(self.chain) + 1
        else:
            # Transaction from wallet to another wallet
            signature_verification = self.verify_transaction_signature(sender_public_key, signature, transaction)
            if signature_verification:
                self.transactions.append(transaction)
                return len(self.chain) + 1
            else:
                return False


# Instantiate the Blockchain
blockchain = Blockchain()

# Instantiate the Node
app = Flask(__name__)
CORS(app)


@app.route('/')
def index():
    return render_template('./index.html')


@app.route('/configure')
def configure():
    return render_template('./configure.html')


@app.route('/transactions/get', methods=['GET'])
def get_transactions():
    transactions = blockchain.transactions
    response = {'transactions': transactions}
    return jsonify(response), 200


@app.route('/chain', methods=['GET'])
def get_chain():
    response = {
        'chain': blockchain.chain,
        'length': len(blockchain.chain)
    }

    return jsonify(response), 200


@app.route('/mine', methods=['GET'])
def mine():
    # We run the proof of work algorithm
    nonce = blockchain.proof_of_work()

    blockchain.submit_transaction(sender_public_key=MINING_SENDER,
                                  recipient_public_key=blockchain.node_id,
                                  signature='',
                                  amount=MINING_REWARD)

    last_block = blockchain.chain[-1]
    previous_hash = blockchain.hash(last_block)
    block = blockchain.create_block(nonce, previous_hash)

    response = {
        'message': 'New block created',
        'block_number': block['block_number'],
        'transactions': block['transactions'],
        'nonce': block['nonce'],
        'previous_hash': block['previous_hash'],
    }
    return jsonify(response), 200


@app.route('/transactions/new', methods=['POST'])
def new_transaction():
    values = request.form
    required = ['confirmation_sender_public_key', 'confirmation_recipient_public_key', 'transaction_signature',
                'confirmation_amount']
    if not all(k in values for k in required):
        return 'Missing values', 400

    transaction_results = blockchain.submit_transaction(values['confirmation_sender_public_key'],
                                                        values['confirmation_recipient_public_key'],
                                                        values['transaction_signature'],
                                                        values['confirmation_amount'])
    if transaction_results == False:
        response = {'message': 'Invalid transaction/signature'}
        return jsonify(response), 406
    else:
        response = {'message': 'Transaction will be added to the Block ' + str(transaction_results)}
        return jsonify(response), 201


@app.route('/nodes/get', methods=['GET'])
def get_nodes():
    nodes = list(blockchain.nodes)
    response = {'nodes': nodes}
    return jsonify(response), 200


@app.route('/nodes/resolve', methods=['GET'])
def consensus():
    replaced = blockchain.resolve_conflicts()

    if replaced:
        response = {
            'message': 'Our chain was replaced',
            'new_chain': blockchain.chain
        }
    else:
        response = {
            'message': 'Our chain is authoritative',
            'chain': blockchain.chain
        }
    return jsonify(response), 200


@app.route('/nodes/register', methods=['POST'])
def register_node():
    values = request.form
    # 127.0.0.1:5002,127.0.0.1:5003, 127.0.0.1:5004
    nodes = values.get('nodes').replace(' ', '').split(',')

    if nodes is None:
        return 'Error: Please supply a valid list of nodes', 400

    for node in nodes:
        blockchain.register_node(node)

    response = {
        'message': 'Nodes have been added',
        'total_nodes': [node for node in blockchain.nodes]
    }
    return jsonify(response), 200



# Medical blockchain health check
@app.route('/health', methods=['GET'])
def health():

    return jsonify({
        'status': 'running',
        'application': 'MediChain'
    }), 200


# Receive signed medical audit events
@app.route('/audit-events', methods=['POST'])
def submit_audit_event():

    data = request.get_json(silent=True)

    if not isinstance(data, dict):

        return jsonify({
            'error': 'Send the audit event as JSON.'
        }), 400

    required_fields = [
        'event_id',
        'user_id',
        'user_role',
        'patient_id',
        'record_id',
        'action',
        'access_status',
        'timestamp',
        'public_key',
        'signature'
    ]

    missing = [
        field for field in required_fields
        if field not in data
    ]

    if missing:

        return jsonify({
            'error': 'Missing required fields.',
            'missing': missing
        }), 400

    try:

        event = create_audit_event(
            user_id=data['user_id'],
            user_role=data['user_role'],
            patient_id=data['patient_id'],
            record_id=data['record_id'],
            action=data['action'],
            access_status=data['access_status'],
            public_key=data['public_key'],
            signature=data['signature'],
            timestamp=data['timestamp'],
            event_id=data['event_id']
        )

        block_number = blockchain.add_audit_event(event)

        if block_number is False:

            return jsonify({
                'error': 'Invalid audit event or digital signature.'
            }), 400

    except (ValueError, TypeError, KeyError) as error:

        return jsonify({
            'error': str(error)
        }), 400

    return jsonify({
        'message': 'Audit event accepted and waiting to be mined.',
        'event': event,
        'target_block': block_number
    }), 201


# Retrieve medical audit events
@app.route('/audit-events', methods=['GET'])
def get_audit_events():

    confirmed = [
        event
        for block in blockchain.chain
        for event in block.get('events', [])
    ]

    pending = blockchain.pending_events

    return jsonify({
        'confirmed_events': confirmed,
        'pending_events': pending,
        'total': len(confirmed) + len(pending)
    }), 200


# Mine pending medical audit events
@app.route('/mine', methods=['POST'])
def mine_audit_events():

    if not blockchain.pending_events:

        return jsonify({
            'error': 'There are no pending audit events to mine.'
        }), 400

    # Avoid mixing pending cryptocurrency transactions
    # with medical audit blocks.
    if blockchain.transactions:

        return jsonify({
            'error': 'Pending cryptocurrency transactions must be resolved first.'
        }), 409

    try:

        block = blockchain.mine_pending_events()

        if block is None:

            return jsonify({
                'error': 'Unable to create medical audit block.'
            }), 400

    except ValueError as error:

        return jsonify({
            'error': str(error)
        }), 400

    return jsonify({
        'message': 'New block mined.',
        'block': block
    }), 201


# Verify blockchain integrity
@app.route('/chain/validate', methods=['GET'])
def validate_chain():

    valid = blockchain.valid_chain(blockchain.chain)

    return jsonify({
        'valid': valid,
        'message': (
            'Blockchain is valid.'
            if valid
            else 'Blockchain integrity check failed.'
        )
    }), 200




if __name__ == '__main__':
    from argparse import ArgumentParser

    parser = ArgumentParser()
    parser.add_argument('-p', '--port', default=5001, type=int, help="port to listen to")
    args = parser.parse_args()
    port = args.port

    app.run(host='127.0.0.1', port=port, debug=True)
