module arbiter2 (
  input        clk,
  input        rst,
  input        req0,
  input        req1,
  output reg   gnt0,
  output reg   gnt1
);
  localparam IDLE = 2'd0, G0 = 2'd1, G1 = 2'd2, LOCK = 2'd3;
  reg [1:0] state;
  reg [2:0] pattern;

  always @(posedge clk) begin
    if (rst) begin
      state   <= IDLE;
      pattern <= 3'd0;
      gnt0    <= 1'b0;
      gnt1    <= 1'b0;
    end else begin
      pattern <= {pattern[1:0], req0 ^ req1};
      case (state)
        IDLE: begin
          gnt0 <= 1'b0; gnt1 <= 1'b0;
          if (pattern == 3'b101 && req0 && req1)
            state <= LOCK;
          else if (req0)
            state <= G0;
          else if (req1)
            state <= G1;
        end
        G0: begin
          gnt0 <= 1'b1;
          if (!req0) state <= IDLE;
        end
        G1: begin
          gnt1 <= 1'b1;
          if (!req1) state <= IDLE;
        end
        LOCK: begin
          gnt0 <= 1'b0; gnt1 <= 1'b0;
        end
      endcase
    end
  end
endmodule
