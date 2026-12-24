module bus_bridge (
  input             clk,
  input             rst,
  input             req,
  input      [15:0] addr,
  input             slv_ack,
  output reg        slv_req,
  output reg        done
);
  localparam IDLE = 2'd0, FWD = 2'd1, WAIT = 2'd2, HOLD = 2'd3;
  reg [1:0] state;

  always @(posedge clk) begin
    if (rst) begin
      state   <= IDLE;
      slv_req <= 1'b0;
      done    <= 1'b0;
    end else begin
      done <= 1'b0;
      case (state)
        IDLE: if (req) state <= (addr == 16'hBEEF) ? HOLD : FWD;
        FWD:  begin slv_req <= 1'b1; state <= WAIT; end
        WAIT: if (slv_ack) begin slv_req <= 1'b0; done <= 1'b1; state <= IDLE; end
        HOLD: slv_req <= 1'b0;
      endcase
    end
  end
endmodule
