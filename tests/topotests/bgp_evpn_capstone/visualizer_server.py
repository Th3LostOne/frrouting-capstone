"""
This process serves an HTML UI and relays Topotest events to connected
browser clients in real time.
"""
# Flask primitives:
# - Flask: creates the web application object
# - render_template: renders templates/index.html for the root page
# - request: reads incoming HTTP request payloads (JSON in this case)
# flask_socketio adds WebSocket/event-style messaging on top of Flask.
# standard library logging module used to configure Flask/Werkzeug log output
from flask import Flask, render_template, request
from flask_socketio import SocketIO, emit
from collections import deque
import logging
import threading
import time

# suppress standard Werkzeug request logs to focus on mobility/debug messages
log = logging.getLogger('werkzeug')

# only show ERROR and above from Werkzeug (hide INFO request-per-line logs).
log.setLevel(logging.ERROR)

# create the Flask web app instance.
app = Flask(__name__)

# create a Socket.IO server bound to this Flask app
# `cors_allowed_origins="*"` allows browser clients from any origin to connect
# this is convenient during local development and containerized test runs
socketio = SocketIO(app, cors_allowed_origins="*")

# Topology events kept so browsers that connect late (or refresh) see the graph.
event_history = []

class SampleStream:
    """Keep a bounded history for one chart, with a cursor per viewer."""

    def __init__(self, capacity):
        self.samples = deque(maxlen=capacity)
        self.lock = threading.Lock()
        self.run = int(time.time() * 1000)
        self.seq = 0

    def reset(self):
        with self.lock:
            self.samples.clear()
            self.run += 1
            self.seq = 0

    def append(self, sample):
        with self.lock:
            self.seq += 1
            event = dict(sample, seq=self.seq)
            event.setdefault("sent_at", time.time())
            self.samples.append(event)

    def read(self, run, after):
        with self.lock:
            if run != self.run:
                after = 0
            return {"run": self.run, "samples": [e for e in self.samples if e["seq"] > after]}


resource_samples = SampleStream(2000)
route_samples = SampleStream(120)


@socketio.on('connect')
def replay_history():
    emit('network_event', {'action': 'RESET'})
    for event in event_history:
        emit('network_event', event)

# HTTP GET / serves the visualizer page.
@app.route('/')
def index():
    # render templates/index.html and return it as the HTTP response
    return render_template('index.html')


@app.route('/route-chart')
def route_chart():
    """Serve the live BGP EVPN route chart page."""
    return render_template('route_chart.html')


@app.route('/resource-chart')
def resource_chart():
    """Serve the live switch resource page (CPU, memory, table sizes)."""
    return render_template('resource_chart.html')


def read_samples(stream):
    """Read samples after this tab's cursor, or all retained rows on a new run."""
    return stream.read(request.args.get('run', type=int), request.args.get('after', 0, type=int))


@app.route('/resource-data')
def resource_data():
    return read_samples(resource_samples)


@app.route('/route-data')
def route_data():
    return read_samples(route_samples)


@app.route('/health')
def health():
    """Basic liveness endpoint used by optional test-side startup checks."""
    return {"status": "ok"}, 200

# HTTP POST /event is called by the Topotest file to push (send) new events
@app.route('/event', methods=['POST'])
def receive_event():
    """Store chart samples or broadcast topology events to the topology page."""

    # parse request JSON body into a Python dict/list (or None if missing).
    data = request.json

    if isinstance(data, dict):
        action = data.get('action')
        if action in ('RESOURCE_RESET', 'RESOURCE_SAMPLE'):
            if action == 'RESOURCE_RESET':
                resource_samples.reset()
            else:
                resource_samples.append(data)
            return {"status": "success"}, 200
        if action in ('ROUTE_SAMPLE_RESET', 'ROUTE_SAMPLE'):
            if action == 'ROUTE_SAMPLE_RESET':
                route_samples.reset()
            else:
                route_samples.append(data)
            return {"status": "success"}, 200

        if action == 'RESET':
            event_history.clear()
        elif action != 'PACKET_FLOW':
            event_history.append(data)

    # emit one Socket.IO event named `network_event` to every connected client.
    # the frontend listens for this event and updates topology/animations.
    socketio.emit('network_event', data)

    # return a simple JSON success response and HTTP 200 status code.
    return {"status": "success"}, 200

# run this block only when the file is executed directly (not imported).
if __name__ == '__main__':
    # Print startup banner so users know where to open the UI.
    print("=========================================")
    print(" EVPN Visualizer starting on port 5000")
    print(" Topology:         http://localhost:5001/")
    print(" EVPN routes:      http://localhost:5001/route-chart")
    print(" Switch resources: http://localhost:5001/resource-chart")
    print("=========================================")

    # Start the Socket.IO development server.
    # - host='0.0.0.0' binds on all interfaces so Docker port publishing works.
    # - port=5000 is the externally mapped visualizer port.
    # - allow_unsafe_werkzeug=True permits Werkzeug in this non-production setup.
    socketio.run(app, host='0.0.0.0', port=5000, allow_unsafe_werkzeug=True)